// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The sink through the SDK's safe test host (IF §14): the export suite (describe, open, close, `deliver` over a
//! scripted FETCH, the generic panic/cancel/zeroize cases), `migrate` (the 1.x bags, through `open` and
//! `Open::settled`) and C-ERRORS. No `unsafe` anywhere in this repo's tests.

use busbar_export_webhook::PLUGIN;
use busbar_plugin_abi::export::FAMILY_COUNTER;
use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;

const URL: &str = "https://hooks.example/ingest?k=1";

/// The operator's form: a secret reference at the header's value.
fn operator(url: &str) -> Vec<u8> {
    format!(r#"{{"url":"{url}","auth_header":{{"name":"Authorization","value":{{"env":"WEBHOOK_AUTHORIZATION"}}}}}}"#).into_bytes()
}

fn receiver() -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"Bearer tok-123");
    needs
}

/// The sink keys its `Idempotency-Key` prefix by the deployment, and answers FAILED with a retry until core has
/// stamped one (post.rs); the harness publishes none by default (busbar 393f0dd09d), so this test publishes one
/// first, as core's boot does before any export instance opens (process-wide: nextest runs each test alone).
#[test]
fn the_export_suite_runs_clean() {
    Harness::admit(&PLUGIN, FakeNeeds::new())
        .expect("the image is admitted")
        .set_deployment(*b"export-webhook-1");
    let mut needs = receiver();
    needs.fetch("POST", URL, 200, &[], b"");
    suites::export(&PLUGIN, &operator(URL), needs);
}

#[test]
fn a_current_bag_settles_nothing() {
    suites::migrate(
        &PLUGIN,
        &operator(URL),
        receiver(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn a_1x_bag_moves_its_limits_to_core() {
    let bag = br#"{"url":"https://hooks.example/ingest?k=1","auth_header":{"name":"Authorization","value":{"env":"W"}},"delivery_timeout_secs":2,"max_inflight_deliveries":64}"#;
    suites::migrate(
        &PLUGIN,
        bag,
        receiver(),
        MigrateExpect::Settled {
            config: Some(br#"{"url":"https://hooks.example/ingest?k=1","auth_header":{"name":"Authorization","value":{"env":"W"}}}"#),
            core_cfg: &[(4, "", br#"{"timeout_ms":2000,"max_inflight":64}"#)],
        },
    );
}

#[test]
fn a_zero_in_flight_bound_becomes_one() {
    let bag = br#"{"url":"https://hooks.example/","max_inflight_deliveries":0}"#;
    suites::migrate(
        &PLUGIN,
        bag,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(br#"{"url":"https://hooks.example/"}"#),
            core_cfg: &[(4, "", br#"{"max_inflight":1}"#)],
        },
    );
}

#[test]
fn the_header_pair_and_its_literal_are_converted_and_lifted() {
    let bag = br#"{"url":"https://hooks.example/","auth_header":["X-Key","tok"],"delivery_timeout_secs":3}"#;
    suites::migrate(
        &PLUGIN,
        bag,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(
                br#"{"url":"https://hooks.example/","auth_header":{"name":"X-Key","value":"tok"}}"#,
            ),
            core_cfg: &[
                (4, "", br#"{"timeout_ms":3000}"#),
                (7, "", br#""/auth_header/value""#),
            ],
        },
    );
}

#[test]
fn a_header_1x_left_out_is_left_out() {
    let bag = br#"{"url":"https://hooks.example/","auth_header":{"name":"Host","value":{"env":"W"}},"max_inflight_deliveries":8}"#;
    suites::migrate(
        &PLUGIN,
        bag,
        receiver(),
        MigrateExpect::Settled {
            config: Some(br#"{"url":"https://hooks.example/"}"#),
            core_cfg: &[(4, "", br#"{"max_inflight":8}"#)],
        },
    );
}

#[test]
fn a_current_bag_with_an_unbuildable_header_is_refused() {
    let bag =
        br#"{"url":"https://hooks.example/","auth_header":{"name":"Host","value":{"env":"W"}}}"#;
    suites::migrate(
        &PLUGIN,
        bag,
        receiver(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
}

#[test]
fn a_timeout_core_would_refuse_is_refused_here_with_its_key_named() {
    let bag = br#"{"url":"https://hooks.example/","delivery_timeout_secs":3600}"#;
    suites::migrate(
        &PLUGIN,
        bag,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
}

/// D287: the sink owns its logs-dropped counter. Its describe states the family (D_METRIC_FAMILY), help byte-identical
/// to the kernel catalogue row it replaces, so core's recorder carries it and core keeps no row of its own.
#[test]
fn the_sink_states_its_logs_dropped_counter() {
    let harness = Harness::admit(&PLUGIN, receiver()).expect("the image is admitted");
    let port = harness
        .open_export("webhook", &operator(URL))
        .expect("the operator's form opens");
    let families: Vec<(u32, &str, &str)> = port
        .metric_families()
        .iter()
        .map(|f| (f.kind, &*f.name, &*f.help))
        .collect();
    assert_eq!(
        families,
        [(
            FAMILY_COUNTER,
            "busbar_webhook_logs_dropped_total",
            "Request-log webhook deliveries shed because the bounded delivery pool was saturated",
        )]
    );
}

#[test]
fn the_diagnostics_file_matches_the_binary() {
    let file = include_bytes!("../../docs/diagnostics.json");
    let live = busbar_plugin_test::errors::diagnostics(file, "busbar-export-webhook")
        .expect("docs/diagnostics.json");
    busbar_plugin_test::errors::same_numbers(&live, busbar_export_webhook::ERRORS, &[])
        .expect("C-ERRORS");
}
