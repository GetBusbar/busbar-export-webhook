// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-URL-CREDENTIAL (pm/triage/PLUGIN-URL-CREDENTIAL.md): a credential written in `settings.url` is either
//! sent exactly as configured or the settings are refused. `target::basic` refuses a userinfo whose username or
//! password does not percent-decode to UTF-8, a `:` in the decoded username, and an ASCII control in either
//! half (the 1.5.5/reqwest reading omitted or emptied them instead). These tests assert that fail-closed rule,
//! the one hook-webrequest applies (hook-webrequest/src/settings.rs `target`): `check` and `open` refuse with
//! R_CONFIG, the words name `settings.url` and carry nothing of the credential, and no FETCH is ever made.
//! `basic_credentials_are_sent_as_decoded_or_refused` in src/tests.rs covers the same rule at the unit level.

use busbar_export_webhook::PLUGIN;
use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::suites::harness::{status_code, Harness, OpenError};
use busbar_plugin_test::FakeNeeds;

/// Text no refusal may echo: every malformed userinfo below carries it in both halves.
const CANARY: &str = "canary";

/// Userinfo no Basic credential can carry as configured, and why.
const MALFORMED: [(&str, &str); 5] = [
    (
        "https://canary%FFuser:canarypw@hooks.example/ingest",
        "username is not UTF-8",
    ),
    (
        "https://canaryuser:canarypw%FF@hooks.example/ingest",
        "password is not UTF-8",
    ),
    (
        "https://canary%3Auser:canarypw@hooks.example/ingest",
        "username holds ':' (RFC 7617)",
    ),
    (
        "https://canary%0Auser:canarypw@hooks.example/ingest",
        "username holds a control character (RFC 7617)",
    ),
    (
        "https://canaryuser:canary%7Fpw@hooks.example/ingest",
        "password holds a control character (RFC 7617)",
    ),
];

fn bag(url: &str) -> Vec<u8> {
    format!(r#"{{"url":"{url}"}}"#).into_bytes()
}

fn refused_without_the_credential(answer: Result<(), OpenError>, url: &str, why: &str, at: &str) {
    let Err(error) = answer else {
        panic!("{at} accepted a url whose {why}: {url}");
    };
    assert_eq!(
        status_code(&error),
        Some(refused::R_CONFIG),
        "{at}, {why}: {error:?}"
    );
    let OpenError::Config { text, .. } = &error else {
        panic!("{at}, {why}: not a settings refusal: {error:?}");
    };
    assert!(text.contains("settings.url"), "{at}, {why}: {text}");
    assert!(!text.contains(CANARY), "{at}, {why}: {text}");
    assert!(!text.contains("hooks.example"), "{at}, {why}: {text}");
}

#[test]
fn a_url_credential_basic_cannot_carry_as_written_is_refused_at_check_and_open() {
    for (url, why) in MALFORMED {
        let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("the image is admitted");
        h.set_deployment(*b"export-webhook-1");
        refused_without_the_credential(h.check("records", &bag(url)), url, why, "check");
        refused_without_the_credential(
            h.open_export("records", &bag(url)).map(|_| ()),
            url,
            why,
            "open",
        );
        let fetched: Vec<_> = h.seen().into_iter().filter(|s| s.op == "fetch").collect();
        assert!(fetched.is_empty(), "{why}: a refused sink sent {fetched:?}");
    }
}

/// The control: a credential Basic can carry is accepted, so the refusals above are about the credential.
#[test]
fn a_url_credential_basic_can_carry_is_accepted() {
    let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("the image is admitted");
    h.set_deployment(*b"export-webhook-1");
    let ok = bag("https://user:p%40ss@hooks.example/ingest");
    h.check("records", &ok).expect("check accepts");
    h.open_export("records", &ok).expect("open accepts");
}
