// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The sink through the SDK's safe test host (IF §14): the export suite (describe, open, close, `deliver` over a
//! scripted FETCH, the generic panic/cancel/zeroize cases), `migrate` (the 1.x bags, through `open` and
//! `Open::settled`). No `unsafe` anywhere in this repo's tests.

use busbar_export_webhook::PLUGIN;
use busbar_plugin_abi::export::STREAM_LOGS;
use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::suites::harness::{status_code, Harness, OpenError};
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
fn the_export_port_advertises_only_logs() {
    let h = Harness::admit(&PLUGIN, receiver()).expect("the image is admitted");
    let port = h.open_export("logs", &operator(URL)).expect("opens");
    assert_eq!(port.streams(), 1 << STREAM_LOGS);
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
fn a_1x_bag_reports_its_numeric_limits_to_core() {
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
fn explicit_null_legacy_limits_are_removed_without_setting_core_limits() {
    for bag in [
        &br#"{"url":"https://hooks.example/","delivery_timeout_secs":null}"#[..],
        &br#"{"url":"https://hooks.example/","max_inflight_deliveries":null}"#[..],
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            FakeNeeds::new(),
            MigrateExpect::Settled {
                config: Some(br#"{"url":"https://hooks.example/"}"#),
                core_cfg: &[],
            },
        );
    }
}

#[test]
fn a_zero_legacy_in_flight_bound_is_reported_as_one() {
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
    let h = Harness::admit(&PLUGIN, receiver().scrubbing()).expect("the image is admitted");
    drop(
        h.open_converting("old", bag)
            .expect("opens without the header"),
    );
    assert!(h.needs().scrub_slots().is_empty());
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
fn a_legacy_object_literal_can_be_omitted_without_other_legacy_fields() {
    let bag =
        br#"{"url":"https://hooks.example/","auth_header":{"name":"Bad Name","value":"demo"}}"#;
    suites::migrate(
        &PLUGIN,
        bag,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(br#"{"url":"https://hooks.example/"}"#),
            core_cfg: &[],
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
fn a_null_legacy_limit_keeps_current_header_validation() {
    let bag = br#"{"url":"https://hooks.example/","auth_header":{"name":"Host","value":{"env":"W"}},"max_inflight_deliveries":null}"#;
    let h = Harness::admit(&PLUGIN, receiver()).expect("the image is admitted");
    let check = h.check("null-limit", bag).expect_err("check refuses");
    assert_eq!(status_code(&check), Some(refused::R_CONFIG));
    let Err(open) = h.open_converting("null-limit", bag) else {
        panic!("converting open accepted the framing field");
    };
    assert_eq!(status_code(&open), Some(refused::R_CONFIG));
}

#[test]
fn a_failed_open_auth_lookup_names_the_field_and_preserves_the_refusal() {
    let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("the image is admitted");
    let bag = operator(URL);
    h.check("auth-lookup", &bag)
        .expect("the secret reference and header name are valid");
    let Err(OpenError::Config { code, text, error }) = h.open_export("auth-lookup", &bag) else {
        panic!("the unscripted secret lookup must refuse open");
    };
    assert_eq!(code, refused::R_DENIED);
    assert!(error.is_none());
    assert_eq!(
        text,
        "could not resolve settings.auth_header.value (core refused the step)"
    );
}

#[test]
fn a_current_bag_with_an_unusable_resolved_header_value_is_refused() {
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"Bearer fixture\x7f");
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    let bag = operator(URL);
    h.check("records", &bag)
        .expect("the header name is valid before the value is resolved");
    let Err(OpenError::Config { code, text, .. }) = h.open_export("records", &bag) else {
        panic!("the resolved value must be refused as a config error");
    };
    assert_eq!(code, refused::R_CONFIG);
    assert!(text.starts_with("settings.auth_header cannot be sent as an HTTP header"));
    assert!(!text.contains("Bearer fixture"));
}

#[test]
fn generated_field_collisions_are_refused_before_resolving_secrets() {
    let h = Harness::admit(&PLUGIN, receiver().scrubbing()).expect("the image is admitted");
    let current = [
        &br#"{"url":"https://hooks.example/","auth_header":{"name":"Content-Type","value":{"env":"W"}}}"#[..],
        &br#"{"url":"https://user@hooks.example/","auth_header":{"name":"Authorization","value":{"env":"W"}}}"#[..],
    ];
    let legacy = br#"{"url":"https://hooks.example/","auth_header":{"name":"IDEMPOTENCY-KEY","value":{"env":"W"}},"max_inflight_deliveries":8}"#;
    for bag in current.into_iter().chain(std::iter::once(&legacy[..])) {
        let check = h.check("collision", bag).expect_err("check refuses");
        assert_eq!(status_code(&check), Some(refused::R_CONFIG));
    }
    for bag in current {
        let Err(open) = h.open("collision", bag) else {
            panic!("open accepted a collision");
        };
        assert_eq!(status_code(&open), Some(refused::R_CONFIG));
    }
    let Err(open) = h.open_converting("collision", legacy) else {
        panic!("converting open accepted a collision");
    };
    assert_eq!(status_code(&open), Some(refused::R_CONFIG));
    assert!(h.needs().scrub_slots().is_empty());
}

#[test]
fn core_metadata_headers_are_refused_before_resolving_secrets() {
    let h = Harness::admit(&PLUGIN, receiver().scrubbing()).expect("the image is admitted");
    for name in ["Busbar-Sealed-Fields", "BUSBAR-SEALED-QUERY"] {
        let header = format!(r#""auth_header":{{"name":"{name}","value":{{"env":"W"}}}}"#);
        let current = format!(r#"{{"url":"https://hooks.example/",{header}}}"#);
        let legacy =
            format!(r#"{{"url":"https://hooks.example/",{header},"max_inflight_deliveries":8}}"#);
        let Err(current_open) = h.open("reserved", current.as_bytes()) else {
            panic!("open accepted core metadata");
        };
        let Err(legacy_open) = h.open_converting("reserved", legacy.as_bytes()) else {
            panic!("converting open accepted core metadata");
        };
        for error in [
            current_open,
            legacy_open,
            h.check("reserved", current.as_bytes())
                .expect_err("check refuses"),
            h.check("reserved", legacy.as_bytes())
                .expect_err("check refuses"),
        ] {
            let OpenError::Config { code, text, .. } = error else {
                panic!("core metadata must be refused as a config error");
            };
            assert_eq!(code, refused::R_CONFIG);
            assert!(text.starts_with("settings.auth_header.name is reserved for core"));
        }
    }
    assert!(h.needs().scrub_slots().is_empty());
}

#[test]
fn a_timeout_core_would_refuse_is_refused_here_with_its_key_named() {
    let bag = br#"{"url":"https://hooks.example/","delivery_timeout_secs":3600}"#;
    let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("the image is admitted");
    let Err(OpenError::Config { code, text, .. }) = h.open_converting("migrate", bag) else {
        panic!("the legacy timeout must be refused as a config error");
    };
    assert_eq!(code, refused::R_CONFIG);
    assert!(
        text.starts_with("settings.delivery_timeout_secs must be <= 600:"),
        "{text}"
    );
    assert!(h.settled("migrate").is_none());
    assert!(h.records().is_empty());
}
