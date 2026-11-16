// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exercises webhook settings, delivery and compatibility behavior.

#[path = "../../testing/settings/integer_token.rs"]
mod settings_profile;
#[path = "../../testing/settings/resolution.rs"]
mod settings_resolution;

use super::*;
#[path = "tests/admission_host.rs"]
pub(super) mod admission_host;
use admission_host::AdmissionHost;
#[path = "tests/audit_fixes.rs"]
mod audit_fixes;
#[path = "tests/delivery_equivalence.rs"]
mod delivery_equivalence;
#[path = "tests/migrate_home.rs"]
mod migrate_home;
use serde_json::json;
use std::sync::{Arc, Mutex};

/// Validate each named instance's delivery bound during the limits phase, then its auth header
/// and deadline during the instances phase. An instance's validity never depends on a sibling.
pub(crate) fn check(phase: CheckPhase, instances: &[(String, serde_json::Value)]) -> Vec<String> {
    check_values(
        phase,
        instances.iter().map(|(name, value)| (name.as_str(), value)),
    )
}

/// The request one line is POSTed as, under `s`: its plain part (the credential-bearing fields ride
/// beside it, sealed).
fn request(s: &Settings, line: &[u8]) -> Request {
    Prepared::new(s.clone()).parts(line).0
}

/// Asserts the fields one POST under `s` sends, in order: `want` is `(name, value)` as the far end
/// receives them.
fn sent(s: &Settings, want: &[(&str, &str)]) {
    let p = Prepared::new(s.clone());
    let (request, sealed) = p.parts(b"{}");
    let ex = Exchange::request_sealed(request, sealed).expect("a request that frames");
    let framed = ex.framed_fields();
    assert_eq!(framed.len(), want.len(), "{framed:?} vs {want:?}");
    let mut held = p.sealed.iter();
    for ((name, value), (want_name, want_value)) in framed.iter().zip(want) {
        assert_eq!(*name, want_name.as_bytes(), "{framed:?}");
        if *value == b"<sealed>" {
            let (_, _, cred) = held.next().expect("a sealed field the instance holds");
            assert!(cred.verify_eq(want_value.as_bytes()), "{want_name}");
        } else {
            assert_eq!(*value, want_value.as_bytes(), "{want_name}");
        }
    }
    assert!(held.next().is_none(), "every sealed field was framed");
}

/// Every sealed credential (Basic userinfo, `auth_header` value) of an https target is marked
/// secure-required, so the host refuses to carry it over an unsecured connection.
#[test]
fn sealed_credentials_of_an_https_target_are_secure_required() {
    let s: Settings = serde_json::from_value(json!({
        "url": "https://u:p@siem.example/in",
        "auth_header": {"name": "Authorization", "value": "Bearer x"}
    }))
    .expect("settings parse");
    let p = Prepared::new(s);
    assert!(p.sealed.len() >= 2, "userinfo and header value are sealed");
    for (_, name, cred) in &p.sealed {
        assert!(cred.secure_required(), "{}", String::from_utf8_lossy(name));
    }
}

fn refused(settings: serde_json::Value) -> String {
    let r = Webhook::validate(settings.to_string().as_bytes()).expect_err("refused");
    assert_eq!(r.outcome(), Outcome::Failed);
    r.text().expect("a refusal says why").to_string()
}

/// The shape refusals are serde's, under the `settings:` prefix — the same derive, field order and
/// words the compiled-in sink used.
#[test]
fn a_settings_shape_refusal_is_the_compiled_in_sinks_line() {
    assert_eq!(
        refused(json!({"url": "https://a.example/", "bogus": 1})),
        "settings: unknown field `bogus`, expected one of `url`, `auth_header`, \
         `max_inflight_deliveries`, `delivery_timeout_secs`"
    );
    assert_eq!(refused(json!({})), "settings: missing field `url`");
    assert_eq!(
        refused(json!({"url": "https://a/", "auth_header": {"name": "A"}})),
        "settings: missing field `value`"
    );
    assert!(Webhook::validate(br#"{"url":"https://a/","max_inflight_deliveries":0}"#).is_ok());
}

/// Validation-phase diagnostics identify each named instance independently.
#[test]
fn the_validation_phase_checks_are_the_compiled_in_sinks_lines() {
    let one = |v: serde_json::Value| {
        let instances = [("w".to_string(), v)];
        let mut lines = check(CheckPhase::Limits, &instances);
        lines.extend(check(CheckPhase::Instances, &instances));
        lines
    };
    assert_eq!(
        one(json!({"url": "https://a/", "max_inflight_deliveries": 0})),
        vec!["export.w: settings.max_inflight_deliveries must be >= 1"]
    );
    assert_eq!(
        one(json!({"url": "https://a/", "max_inflight_deliveries": 2305843009213693952u64})),
        vec!["export.w: settings.max_inflight_deliveries must be <= 2305843009213693951"]
    );
    assert!(
        one(json!({"url": "https://a/", "max_inflight_deliveries": 2305843009213693951u64}))
            .is_empty()
    );
    assert_eq!(
        one(json!({"url": "https://a/b", "delivery_timeout_secs": 0})),
        vec![
            "export.w: the `module: request-log-webhook` export instance targeting 'https://a/***' (#0) sets \
             settings.delivery_timeout_secs: 0 — it must be >= 1"
        ]
    );
    assert_eq!(
        one(json!({"url": "https://a/b", "delivery_timeout_secs": u64::MAX})),
        vec![format!(
            "export.w: the `module: request-log-webhook` export instance targeting 'https://a/***' (#0) sets \
             settings.delivery_timeout_secs: {}, above the 946080000-second (30-year) ceiling \
             every duration is bounded by — a delivery deadline that far out overflows the clock",
            u64::MAX
        )]
    );
    // The accepted edges of the deadline: 1 second and the 30-year ceiling pass, one past it is refused.
    assert!(one(json!({"url": "https://a/b", "delivery_timeout_secs": 1})).is_empty());
    assert!(
        one(json!({"url": "https://a/b", "delivery_timeout_secs": MAX_DURATION_SECS})).is_empty()
    );
    assert_eq!(
        one(json!({"url": "https://a/b", "delivery_timeout_secs": MAX_DURATION_SECS + 1})).len(),
        1
    );
    // Each instance reports its own invalid setting even beside a positive sibling.
    let two_instances = [
        (
            "a".into(),
            json!({"url": "https://a/", "max_inflight_deliveries": 0}),
        ),
        (
            "b".into(),
            json!({"url": "https://b/", "max_inflight_deliveries": 8, "delivery_timeout_secs": 0}),
        ),
    ];
    let mut two = check(CheckPhase::Limits, &two_instances);
    two.extend(check(CheckPhase::Instances, &two_instances));
    assert_eq!(two.len(), 2, "{two:?}");
    assert_eq!(
        two[0],
        "export.a: settings.max_inflight_deliveries must be >= 1"
    );
    assert!(two[1].contains("'https://b' (#1)"), "{two:?}");
    assert!(check(CheckPhase::Limits, &[]).is_empty());

    let both = [(
        "w".to_string(),
        json!({"url": "https://a/", "max_inflight_deliveries": 0, "delivery_timeout_secs": 0}),
    )];
    assert_eq!(check(CheckPhase::Limits, &both).len(), 1);
    assert!(check(CheckPhase::Limits, &both)[0].contains("max_inflight_deliveries"));
    assert_eq!(check(CheckPhase::Instances, &both).len(), 1);
    assert!(check(CheckPhase::Instances, &both)[0].contains("delivery_timeout_secs"));
}

/// One logged event: every field it carried, by name, and its message.
type Event = Vec<(String, String)>;

/// The `tracing` events captured, in order.
#[derive(Default, Clone)]
struct Capture(Arc<Mutex<Vec<Event>>>);

struct Fields(Event);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .push((field.name().to_string(), format!("{value:?}")));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut v = Fields(Vec::new());
        event.record(&mut v);
        v.0.push(("level".to_string(), event.metadata().level().to_string()));
        self.0.lock().unwrap().push(v.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Run `f` and return every event it logged, in order.
fn logged(f: impl FnOnce()) -> Vec<Event> {
    let cap = Capture::default();
    tracing::subscriber::with_default(cap.clone(), f);
    let got = cap.0.lock().unwrap().clone();
    got
}

fn field(e: &Event, name: &str) -> String {
    e.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| panic!("no `{name}` in {e:?}"))
}

fn settings(v: serde_json::Value) -> Settings {
    serde_json::from_value(v).expect("settings parse")
}

/// What became of one line POSTed to `url` with an auth header of value `header_value`, reported as
/// the delivery loop reports it: through the settings prepared for them ([`Prepared::report`]).
fn report(url: &str, header_value: Option<&str>, answered: Result<ExchangeResponse, ConnFailure>) {
    let mut section = json!({ "url": url });
    if let Some(value) = header_value {
        section["auth_header"] = json!({ "name": "x-key", "value": value });
    }
    Prepared::new(settings(section)).report(answered);
}

fn reply(status: u16) -> Result<ExchangeResponse, ConnFailure> {
    Ok(ExchangeResponse {
        status,
        ..ExchangeResponse::default()
    })
}

/// A delivery POSTs the compact JSON line to the target's path and query with its fields in order.
#[test]
fn a_delivery_posts_the_line() {
    let s = settings(json!({
        "url": "https://siem.example/in?k=v",
        "auth_header": {"name": "Authorization", "value": "Bearer x"},
        "delivery_timeout_secs": 9
    }));
    let line = br#"{"ts":7,"pool":"p","outcome":"ok"}"#;
    assert_eq!(
        request(&s, line),
        Request {
            method: b"POST".to_vec(),
            target: b"/in?k=v".to_vec(),
            fields: vec![(b"content-type".to_vec(), b"application/json".to_vec())],
            body: line.to_vec(),
            timeout_ms: 9000,
        }
    );
    sent(
        &s,
        &[
            ("content-type", "application/json"),
            ("authorization", "Bearer x"),
        ],
    );
    let bare = settings(json!({"url": "https://siem.example"}));
    assert_eq!(request(&bare, b"{}").target, b"/".to_vec());
    sent(&bare, &[("content-type", "application/json")]);
    assert_eq!(request(&bare, b"{}").timeout_ms, 2000);
}

/// The `Basic` header value for raw `user:password` bytes, encoded at test time.
fn basic_bytes(raw: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

fn basic(raw: &str) -> String {
    basic_bytes(raw.as_bytes())
}

#[test]
fn a_userinfo_in_the_url_is_sent_as_basic_as_1_5_5_sent_it() {
    for (url, sent) in [
        ("https://user:pass@siem.example/in", Some("user:pass")),
        (
            "https://Aladdin:open%20sesame@siem.example/in",
            Some("Aladdin:open sesame"),
        ),
        ("https://user@siem.example/in", Some("user:")),
        ("https://user:@siem.example/in", Some("user:")),
        ("https://:pass@siem.example/in", Some(":pass")),
        (
            "https://us%40er:p%3Ass%20w@siem.example/in",
            Some("us@er:p:ss w"),
        ),
        ("https://jos%C3%A9:pw@siem.example/in", Some("josé:pw")),
        ("https://jos\u{e9}:pw@siem.example/in", Some("josé:pw")),
        ("https://a%zz:b@siem.example/in", Some("a%zz:b")),
        ("https://u:%FF@siem.example/in", Some("u:")),
        ("https://%FF:pw@siem.example/in", None),
        ("https://siem.example/in", None),
        ("not a url", None),
    ] {
        assert_eq!(basic_authorization(url), sent.map(basic), "{url}");
    }

    for (userinfo, raw) in [
        ("f", b"f:".as_slice()),
        ("fo", b"fo:"),
        ("foo", b"foo:"),
        ("foob", b"foob:"),
        ("fooba", b"fooba:"),
        ("foobar", b"foobar:"),
        ("xx:%EF%BF%BF", b"xx:\xef\xbf\xbf"),
    ] {
        let encoded = basic_bytes(raw);
        let url = format!("https://{userinfo}@siem.example/in");
        assert_eq!(
            basic_authorization(&url).as_deref(),
            Some(encoded.as_str()),
            "{userinfo}"
        );
    }
}

#[test]
fn the_userinfo_field_rides_beside_a_configured_auth_header_as_in_1_5_5() {
    let basic_value = basic("user:pass");
    let basic = ("authorization", basic_value.as_str());
    let json = ("content-type", "application/json");
    let both = settings(json!({
        "url": "https://user:pass@siem.example/in?k=v",
        "auth_header": {"name": "Authorization", "value": "Bearer x"}
    }));
    sent(&both, &[basic, ("authorization", "Bearer x"), json]);
    assert_eq!(request(&both, b"{}").target, b"/in?k=v".to_vec());
    let other = settings(json!({
        "url": "https://user:pass@siem.example/in",
        "auth_header": {"name": "X-Api-Key", "value": "k"}
    }));
    sent(&other, &[basic, json, ("x-api-key", "k")]);
    let alone = settings(json!({"url": "https://user:pass@siem.example/in"}));
    sent(&alone, &[basic, json]);
}

#[test]
fn a_configured_auth_header_name_goes_lower_case_as_1_5_5_sent_it() {
    for (name, lowered) in [
        ("Authorization", "authorization"),
        ("X-Api-Key", "x-api-key"),
    ] {
        let s = settings(json!({
            "url": "https://siem.example/in",
            "auth_header": {"name": name, "value": "k"}
        }));
        sent(&s, &[("content-type", "application/json"), (lowered, "k")]);
    }
}

/// A non-2xx answer and a transport failure each drop the line and raise their code at WARN (1.5.5's
/// level).
#[test]
fn a_failed_delivery_raises_its_code_once() {
    let url = "https://user:pw@siem.example/in";
    let got = logged(|| {
        report(url, None, reply(204));
        report(url, None, reply(503));
        report(url, None, Err(ConnFailure::Failed("timed out".into())));
    });
    let names = |e: &Event| {
        e.iter()
            .map(|(n, _)| n.clone())
            .filter(|n| n != "message" && n != "level")
            .collect::<Vec<_>>()
    };
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(names(&got[0]), ["diag", "webhook_url", "status"]);
    assert_eq!(field(&got[0], "diag"), "BUSBAR-7071");

    assert_eq!(
        field(&got[0], "webhook_url"),
        "\"https://***@siem.example/***\""
    );
    assert_eq!(field(&got[0], "status"), "503");
    assert_eq!(names(&got[1]), ["diag", "webhook_url", "error_kind"]);
    assert_eq!(field(&got[1], "diag"), "BUSBAR-7072");
    assert_eq!(field(&got[1], "error_kind"), "timed out");
    assert_eq!(field(&got[0], "level"), "WARN");
    assert_eq!(field(&got[1], "level"), "WARN");
    assert_eq!(
        field(&got[1], "message"),
        "request-log webhook delivery failed (transport error); this log was dropped"
    );
}

/// The 2xx boundary is 200..=299 (1.5.5's `is_success()`): 199 and 300 are each one BUSBAR-7071.
#[test]
fn the_success_boundary_is_200_to_299() {
    for (status, raises) in [(199u16, true), (200, false), (299, false), (300, true)] {
        let got = logged(|| report("https://a.example/", None, reply(status)));
        assert_eq!(got.len(), usize::from(raises), "{status}: {got:?}");
    }
}

/// Admission diagnostics name the current setting without inventing a host refusal reason.
#[test]
fn a_refused_target_names_the_current_setting_and_host_reason() {
    let refused = ConnFailure::Refused("destination refused".into());
    for (url, shown) in [
        ("http://127.0.0.1:4000/sidecar", "http://127.0.0.1:4000/***"),
        (
            "HTTP://authuser:authpass@siem.example/in",
            "http://***@siem.example/***",
        ),
        ("https://authuser:authpass@/x", "https:***"),
        (
            "HTTPS://authuser:authpass@169.254.169.254/in",
            "https://***@169.254.169.254/***",
        ),
    ] {
        assert_eq!(
            refusal_words(url, None, &refused),
            format!("settings.url '{shown}': destination refused")
        );
    }
    assert_eq!(
        refusal_words("http://siem.example/in", None, &ConnFailure::Unarmed),
        "settings.url 'http://siem.example/***': the instance was handed no connector"
    );
}

/// With no verdict to be had, the instance is disabled once, in BUSBAR-7070's words, and stays so
/// until a reload.
#[test]
fn an_unadmitted_target_disables_the_instance_once() {
    for (url, shown) in [
        ("https://a.example/", "https://a.example"),
        (
            "https://authuser:authpass@a.example/private?token=secret",
            "https://***@a.example/***?***",
        ),
    ] {
        let settings = json!({"url": url}).to_string();
        let w = Webhook::open(settings.as_bytes(), &[], 1).expect("opens");
        let got = logged(|| {
            assert!(!w.admitted(None));
            assert!(!w.admitted(None));
        });
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(field(&got[0], "diag"), "BUSBAR-7070");
        assert_eq!(field(&got[0], "level"), "ERROR");
        assert_eq!(
            field(&got[0], "message"),
            format!("settings.url '{shown}': the instance was handed no connector; disabling this webhook exporter")
        );
        w.refresh(br#"{"url":"https://b.example/"}"#, &[], 2)
            .expect("a refresh applies");
        let refreshed = logged(|| {
            assert!(!w.admitted(None));
            assert!(!w.admitted(None));
        });
        assert_eq!(refreshed.len(), 1, "{refreshed:?}");
        assert_eq!(field(&refreshed[0], "diag"), "BUSBAR-7070");
        assert_eq!(field(&refreshed[0], "level"), "ERROR");
        assert_eq!(
            field(&refreshed[0], "message"),
            "settings.url 'https://b.example': the instance was handed no connector; disabling this webhook exporter"
        );
        assert_eq!(w.settings().url, "https://b.example/");
    }
}

/// The Statement: name, NO in-flight ceiling of its own (`u32::MAX`: the operator's
/// `max_inflight_deliveries` bounds it), alias, stream and need.
#[test]
fn the_statement_states_the_sink() {
    assert_eq!(STATEMENT.name.len, NAME.len());
    assert_eq!(STATEMENT.max_inflight, u32::MAX);
    assert_eq!(
        REWRITES[0].class,
        busbar_contract::abi::mechanism::door::REWRITE_ALIAS
    );
    assert_eq!(REWRITES[0].from.len, ALIAS.len());
    assert_eq!(STREAMS, &[ExportStream::Logs as u8]);
    assert_eq!(TAIL.routes_len, 0);
    assert_eq!(STATEMENT.needs_len, 1);
    assert_eq!(NEEDS[0].direction, DIRECTION_OUTBOUND);
    assert_eq!(NEEDS[0].egress_class, EGRESS_OPEN_WEB);
    assert_eq!(NEEDS[0].target_from.len, "settings.url".len());
    assert_eq!(TARGET_FROM, "settings.url");
}

/// The declaration both doors state: the shed counter and the four catalogue codes it raises.
#[test]
fn the_declaration_states_the_shed_counter_and_the_codes() {
    let d: serde_json::Value = serde_json::from_str(DECLARES).unwrap();
    assert_eq!(ALIAS, "request-log-webhook");
    assert_eq!(
        d["metrics"],
        json!([{"name": "busbar_webhook_logs_dropped_total", "type": "counter", "shed": true}])
    );
    let codes: Vec<u64> = d["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["code"].as_u64().unwrap())
        .collect();
    assert_eq!(codes, vec![7070, 7071, 7072, 7109]);
}

/// Every metric a catalogue action cites (a backticked `*_total` token) is a series the declaration
/// names.
#[test]
fn a_catalogue_action_cites_only_declared_metrics() {
    let d: serde_json::Value = serde_json::from_str(DECLARES).unwrap();
    let declared: Vec<&str> = d["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    for c in d["diagnostics"].as_array().unwrap() {
        let action = c["action"].as_str().unwrap();
        for cited in action.split('`').skip(1).step_by(2) {
            if cited.to_ascii_lowercase().ends_with("_total") {
                assert!(
                    declared.contains(&cited),
                    "BUSBAR-{} cites `{cited}`, which is not a declared metric {declared:?}",
                    c["code"]
                );
            }
        }
    }
}

/// A validation error names the target, never its userinfo (EHOOK-3): the deadline refusals echo
/// only the masked target.
#[test]
fn validation_errors_mask_the_targets_userinfo() {
    for (url, shown) in [
        ("https://u:s3cret@h.example/x", "https://***@h.example/***"),
        ("https://:s3cret@h.example/x", "https://***@h.example/***"),
        ("https://s3cret@h.example/x", "https://***@h.example/***"),
        ("https://u:s3cret@/x", "https:***"),
    ] {
        let instances = [(
            "w".to_string(),
            json!({"url": url, "delivery_timeout_secs": 0}),
        )];
        let lines = check(CheckPhase::Instances, &instances);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains(&format!("targeting '{shown}' (#0)")),
            "{lines:?}"
        );
        assert!(!lines[0].contains("s3cret"), "{lines:?}");
        let instances = [(
            "w".to_string(),
            json!({"url": url, "delivery_timeout_secs": u64::MAX}),
        )];
        let lines = check(CheckPhase::Instances, &instances);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains(&format!("targeting '{shown}' (#0)")),
            "{lines:?}"
        );
        assert!(!lines[0].contains("s3cret"), "{lines:?}");
    }
    assert_eq!(mask_url("https://u:p@/x"), "https://***@/x");
}

/// The lines naming a userinfo target hide its path and normalize its scheme: the BUSBAR-7070
/// line and the check findings alike.
#[test]
fn the_lines_naming_a_userinfo_target_read_exactly() {
    use busbar_contract::abi::mechanism::call::Outcome;
    use busbar_contract::abi::mechanism::ticket::Ticket;
    use std::task::Poll;
    let fake_host = AdmissionHost::new(Outcome::Refused);
    let host = fake_host.host();
    for (url, line) in [
        (
            "HTTP://operator:s3cret@siem.example/in",
            "settings.url 'http://***@siem.example/***': destination refused; disabling this webhook exporter",
        ),
        (
            "https://operator:s3cret@169.254.169.254/in",
            "settings.url 'https://***@169.254.169.254/***': destination refused; disabling this webhook exporter",
        ),
    ] {
        let settings = json!({ "url": url }).to_string();
        let w = Webhook::open(settings.as_bytes(), &[], 1).expect("opens");
        let got = logged(|| assert!(matches!(w.ready(&host, Ticket::NONE), Poll::Ready(Ok(())))));
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(field(&got[0], "diag"), "BUSBAR-7070");
        assert_eq!(field(&got[0], "message"), line);
    }

    let url = "https://operator:s3cret@siem.example/in";
    let lines =
        |settings: serde_json::Value| check(CheckPhase::Instances, &[("w".to_string(), settings)]);
    assert_eq!(
        lines(json!({"url": url, "auth_header": {"name": "Bad Name", "value": "Bearer s3cret"}})),
        vec![
            "export.w: the `module: request-log-webhook` export instance targeting \
             'https://***@siem.example/***' (#0) sets settings.auth_header with a name or value \
             that is not a valid HTTP header (the name must be a non-empty RFC 9110 token, and \
             the value may hold no control byte other than tab); 1.5.5 left such a header out and \
             sent the log without it — fix or remove the header"
                .to_string()
        ]
    );
    assert_eq!(
        lines(json!({"url": url, "delivery_timeout_secs": 0})),
        vec![
            "export.w: the `module: request-log-webhook` export instance targeting \
             'https://***@siem.example/***' (#0) sets settings.delivery_timeout_secs: 0 — it must be >= 1"
                .to_string()
        ]
    );
    assert_eq!(
        lines(json!({"url": url, "delivery_timeout_secs": u64::MAX})),
        vec![
            "export.w: the `module: request-log-webhook` export instance targeting \
             'https://***@siem.example/***' (#0) sets settings.delivery_timeout_secs: \
             18446744073709551615, above the 946080000-second (30-year) ceiling every duration \
             is bounded by — a delivery deadline that far out overflows the clock"
                .to_string()
        ]
    );
}

/// DISCOVERY AT BOOT: `ready` asks the host's verdict once and never refuses the boot.
#[test]
fn ready_asks_the_verdict_at_boot_and_never_refuses_it() {
    use busbar_contract::abi::mechanism::ticket::Ticket;
    use std::task::Poll;

    let fake_host = AdmissionHost::new(Outcome::Refused);
    let host = fake_host.host();
    let w = Webhook::open(br#"{"url":"http://127.0.0.1:4000/sidecar"}"#, &[], 1).expect("opens");
    let got = logged(|| assert!(matches!(w.ready(&host, Ticket::NONE), Poll::Ready(Ok(())))));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(field(&got[0], "diag"), "BUSBAR-7070");
    assert_eq!(field(&got[0], "level"), "ERROR");
    assert_eq!(
        logged(|| assert!(!w.admitted(Some(&host)))).len(),
        0,
        "asked once"
    );
}

#[test]
fn a_refresh_never_shows_new_settings_beside_the_old_verdict() {
    let w = Webhook::open(br#"{"url":"https://a.example/x"}"#, &[], 1).expect("opens");
    *w.live.lock().unwrap() = Some(false);
    std::thread::scope(|scope| {
        let guard = w.live.lock().unwrap();
        scope.spawn(|| {
            w.refresh(br#"{"url":"https://b.example/x"}"#, &[], 2)
                .expect("refreshes")
        });
        for _ in 0..30 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            assert_eq!(
                w.settings().url,
                "https://a.example/x",
                "new settings visible while the old verdict is still held"
            );
        }
        drop(guard);
    });
    assert_eq!(w.settings().url, "https://b.example/x");
    assert_eq!(*w.live.lock().unwrap(), None);
}

/// `ready` reads the HOST's verdict, not "no host": over a fake host whose `need.admit` refuses, an
/// http target is disabled with the host's reason, naming the current setting.
#[test]
fn ready_reads_the_hosts_refusal_and_names_the_current_setting() {
    use busbar_contract::abi::mechanism::call::Outcome;
    use busbar_contract::abi::mechanism::ticket::Ticket;
    use std::task::Poll;
    let fake_host = AdmissionHost::new(Outcome::Refused);
    let host = fake_host.host();
    let w = Webhook::open(br#"{"url":"http://127.0.0.1:4000/sidecar"}"#, &[], 1).expect("opens");
    let got = logged(|| assert!(matches!(w.ready(&host, Ticket::NONE), Poll::Ready(Ok(())))));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(field(&got[0], "diag"), "BUSBAR-7070");
    assert!(
        field(&got[0], "message")
            .contains("settings.url 'http://127.0.0.1:4000/***': destination refused"),
        "{got:?}"
    );
}

/// THE CHECK SLOT THROUGH THE DOOR: the phase maps to its check, its findings are leased as JSON,
/// and an unknown phase is refused.
#[test]
fn the_check_slot_maps_its_phase_and_leases_the_findings() {
    let probe = crate::wipe_probe::Probe::start();
    use busbar_contract::abi::export::{
        CheckIn, CheckInstance, CheckOut, CHECK_PHASE_INSTANCES, CHECK_PHASE_LIMITS,
    };
    use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Outcome};
    use busbar_contract::abi::mechanism::lifecycle::slot;
    use busbar_contract::abi::sdk::door::{blank_in, blank_out};
    use busbar_plugin_loader::dispatch::Frame;
    let open_settings = br#"{"url":"https://a.example/x"}"#;
    let check_settings = br#"{"url":"https://a.example/x","delivery_timeout_secs":0}"#;
    let (_dispatcher, plugin) = loaded_for_test(open_settings);
    let rows = [CheckInstance {
        name: AbiStr::of("w"),
        settings: Blob::json(check_settings),
    }];
    let check = |phase| {
        let mut input: CheckIn = blank_in();
        input.phase = phase;
        input.instances = rows.as_ptr();
        input.instances_len = rows.len();
        let mut frame = Frame::new(input, blank_out::<CheckOut>());
        let called = plugin.call(busbar_contract::abi::export::slot::CHECK, &mut frame);
        let findings_len = frame.out.findings.len;
        if called.lease != 0 {
            let mut release: busbar_contract::abi::mechanism::lifecycle::ReleaseIn = blank_in();
            release.lease = called.lease;
            assert_eq!(
                plugin
                    .call(
                        slot::RELEASE,
                        &mut Frame::new(
                            release,
                            blank_out::<busbar_contract::abi::mechanism::call::OutHead>()
                        )
                    )
                    .outcome,
                Outcome::Ready
            );
        }
        (called, findings_len)
    };
    let expected = self::check(
        CheckPhase::Instances,
        &[(
            "w".to_string(),
            serde_json::from_slice(check_settings).unwrap(),
        )],
    );
    assert!(!expected.is_empty(), "a 0-second deadline is a finding");
    let (found, findings_len) = check(CHECK_PHASE_INSTANCES);
    assert_eq!(found.outcome, Outcome::Ready);
    assert_ne!(findings_len, 0, "the findings are leased");
    // The leased findings, read back through the loader's own check path (a JSON array).
    let lines = busbar_plugin_loader::export_door::check(
        &plugin,
        CHECK_PHASE_INSTANCES,
        &[(
            "w".to_string(),
            busbar_contract::secure::SecureVec::from(&check_settings[..]),
        )],
    )
    .expect("a JSON array");
    assert_eq!(lines, expected);
    let (limits, findings_len) = check(CHECK_PHASE_LIMITS);
    assert_eq!(limits.outcome, Outcome::Ready);
    assert_eq!(findings_len, 0);
    let (unknown, _) = check(7);
    assert_eq!(unknown.outcome, Outcome::Refused);
    assert_eq!(
        unknown.error.as_deref(),
        Some(crate::UNKNOWN_PHASE.as_bytes())
    );
    let closed = plugin.call(
        slot::CLOSE,
        &mut Frame::new(
            blank_in::<busbar_contract::abi::mechanism::call::InHead>(),
            blank_out::<busbar_contract::abi::mechanism::call::OutHead>(),
        ),
    );
    assert_eq!(closed.outcome, Outcome::Ready);
    drop(plugin);
    drop(_dispatcher);
    probe
        .finish()
        .assert_wiped_on_linux(&["check settings JSON"]);
}

#[test]
fn an_auth_header_1_5_5_could_not_build_is_left_out_and_the_line_still_sent() {
    let json = ("content-type", "application/json");
    for (name, value) in [
        ("Bad Name", "Bearer x"),
        ("", "Bearer x"),
        ("X-K\u{e9}y", "k"),
        ("Authorization:", "k"),
        ("Authorization", "Bearer x\r\nX-Injected: 1"),
        ("Authorization", "Bearer \u{7f}"),
        ("Authorization", "Bearer \u{0}"),
    ] {
        let s = settings(json!({
            "url": "https://siem.example/in",
            "auth_header": {"name": name, "value": value}
        }));
        sent(&s, &[json]);
    }
    for (name, value) in [
        ("X-Api-Key", "k\tv"),
        ("x!#$%&'*+-.^_`|~1", "caf\u{e9} \"ok\""),
        ("Authorization", ""),
    ] {
        let s = settings(json!({
            "url": "https://siem.example/in",
            "auth_header": {"name": name, "value": value}
        }));
        sent(&s, &[json, (&name.to_ascii_lowercase(), value)]);
    }
}

#[test]
fn the_settings_schema_marks_no_nested_secret() {
    let schema: serde_json::Value = serde_json::from_str(include_str!("../settings.schema.json"))
        .expect("the settings schema is JSON");
    let props = schema["properties"].as_object().expect("root properties");
    let keys: std::collections::BTreeSet<&str> = props.keys().map(String::as_str).collect();
    assert_eq!(
        keys.into_iter().collect::<Vec<_>>(),
        [
            "auth_header",
            "delivery_timeout_secs",
            "max_inflight_deliveries",
            "url"
        ]
    );
    fn marked_below_root(v: &serde_json::Value, depth: u32) -> bool {
        match v {
            serde_json::Value::Object(o) => {
                (depth > 1 && o.get("x-busbar-secret").is_some())
                    || o.iter().any(|(k, child)| {
                        let deeper = if k == "properties" { depth + 1 } else { depth };
                        match child {
                            serde_json::Value::Object(m) if k == "properties" => {
                                m.values().any(|f| marked_below_root(f, deeper))
                            }
                            _ => marked_below_root(child, depth),
                        }
                    })
            }
            serde_json::Value::Array(a) => a.iter().any(|x| marked_below_root(x, depth)),
            _ => false,
        }
    }
    assert!(
        !marked_below_root(&schema, 0),
        "no secret marker below the root"
    );
    let header_values = schema["properties"]["auth_header"]["properties"]["value"]["oneOf"]
        .as_array()
        .expect("header values accept literals and resolved references");
    assert!(header_values.iter().any(|v| v["type"] == "string"));
    assert!(header_values
        .iter()
        .any(|v| v["$ref"] == "#/$defs/reference"));
    let description = schema["properties"]["auth_header"]["properties"]["value"]["description"]
        .as_str()
        .expect("a description");
    assert!(!description.contains("${"), "{description}");
    assert!(description.contains("reference"), "{description}");
}

#[test]
fn the_auth_header_value_is_redacted_from_debug() {
    let header = ExportAuthHeader {
        name: "Authorization".into(),
        value: String::from("Bearer s3cret-token").into(),
    };
    let settings = WebhookSettings {
        url: "https://siem.example/in".into(),
        auth_header: Some(header.clone()),
        max_inflight_deliveries: 1,
        delivery_timeout_secs: 1,
    };
    for text in [
        format!("{header:?}"),
        format!("{header:#?}"),
        format!("{settings:?}"),
        format!("{settings:#?}"),
    ] {
        assert!(!text.contains("s3cret"), "the value leaked: {text}");
        assert!(text.contains("Authorization"), "the name is kept: {text}");
        assert!(
            text.contains("<redacted>"),
            "the value is marked redacted: {text}"
        );
    }
}

/// THE TARGET URL'S USERINFO NEVER RENDERS THROUGH `Debug` (§11.13): a `user:password@` in the url is
/// shown as `***@`.
#[test]
fn the_url_userinfo_is_masked_in_debug() {
    let settings = WebhookSettings {
        url: "https://ops:hunter2@siem.example/in".into(),
        auth_header: None,
        max_inflight_deliveries: 1,
        delivery_timeout_secs: 1,
    };
    for text in [format!("{settings:?}"), format!("{settings:#?}")] {
        assert!(!text.contains("hunter2"), "the password leaked: {text}");
        assert!(text.contains("siem.example"), "the host is kept: {text}");
    }
}

const CANARY: &str = "CANARY7f2a9e";

/// Every string any captured event carries, flattened, for a canary search.
fn all_text(events: &[Event]) -> String {
    events
        .iter()
        .flat_map(|e| e.iter().map(|(n, v)| format!("{n}={v}\n")))
        .collect()
}

#[test]
fn a_mistyped_auth_header_never_reaches_the_refusal() {
    let r =
        refused(json!({"url": "https://a.example/", "auth_header": format!("Bearer {CANARY}")}));
    assert!(
        !r.contains(CANARY),
        "the refusal carried the credential: {r}"
    );

    assert!(r.starts_with("settings: invalid type: string "), "{r}");
    assert!(r.contains("expected struct ExportAuthHeader"), "{r}");

    let r = refused(
        json!({"url": "https://a.example/", "auth_header": {"name": "Authorization", "value": [format!("Bearer {CANARY}")]}}),
    );
    assert!(
        !r.contains(CANARY),
        "the refusal carried the credential: {r}"
    );
}

#[test]
fn a_failed_delivery_never_logs_the_targets_path_query_or_the_hosts_echo_of_them() {
    let url = format!("https://hooks.example/services/T000/B000/{CANARY}?api_key={CANARY}x");
    let got = logged(|| {
        report(&url, None, reply(503));
        report(
            &url,
            None,
            Err(ConnFailure::Failed(format!(
                "error sending request for url ({url}): connection reset"
            ))),
        );
    });
    assert_eq!(got.len(), 2, "{got:?}");
    let text = all_text(&got);
    assert!(
        !text.contains(CANARY),
        "a delivery log carried the credential:\n{text}"
    );

    assert!(text.contains("hooks.example"), "{text}");
}

/// The scrub also covers the percent-decoded forms: a host that echoes the URL decoded (`p@ss`,
/// `/hook/T/X`) must not leak what the encoded URL hid.
#[test]
fn a_failed_delivery_never_logs_the_percent_decoded_credential_or_path() {
    let url = format!("https://u:p%40ss-{CANARY}@hooks.example/hook/T%2F{CANARY}");
    let got = logged(|| {
        report(
            &url,
            None,
            Err(ConnFailure::Failed(format!(
                "error sending request for https://u:p@ss-{CANARY}@hooks.example/hook/T/{CANARY}: reset"
            ))),
        );
    });
    assert_eq!(got.len(), 1, "{got:?}");
    let text = all_text(&got);
    assert!(
        !text.contains(CANARY),
        "a delivery log carried the decoded credential:\n{text}"
    );
    assert!(text.contains("hooks.example"), "{text}");
}

/// The log target keeps scheme, host and port; everything that can carry a secret is `***`.
#[test]
fn the_log_target_names_only_scheme_host_and_port() {
    assert_eq!(
        log_target("https://a.example/").to_string(),
        "https://a.example"
    );
    assert_eq!(
        log_target("https://a.example:8443").to_string(),
        "https://a.example:8443"
    );
    assert_eq!(
        log_target("https://u:p@a.example/s/T/B/X?k=v#f").to_string(),
        "https://***@a.example/***?***"
    );
    assert_eq!(log_target("https://u:p@/x").to_string(), "https:***");
    assert_eq!(log_target("not a url").to_string(), "***");
}

#[test]
fn open_and_refresh_refuse_settings_that_do_not_parse() {
    let bad = br#"{"url":"https://a.example/","bogus":1}"#;
    let want = Webhook::validate(bad).expect_err("refused");
    let opened = Webhook::open(bad, &[], 1).expect_err("open refuses");
    assert_eq!(opened, want);
    let w = Webhook::open(br#"{"url":"https://a.example/"}"#, &[], 1).expect("opens");
    assert_eq!(w.refresh(bad, &[], 2).expect_err("refresh refuses"), want);
    assert_eq!(
        w.settings().url,
        "https://a.example/",
        "a refused refresh keeps the old settings"
    );
}

#[test]
fn an_ambiguous_url_is_refused_without_its_credential() {
    for (url, secret) in [
        ("https://tok/en@siem.example/in", "tok/en"),
        ("https://u:123/x@siem.example/in", "u:123/x"),
        ("https://siem.example/in?k=a@b", "k=a"),
    ] {
        let settings = json!({ "url": url }).to_string();
        let refusal = Webhook::validate(settings.as_bytes()).expect_err(url);
        let text = refusal.text().expect("a refusal says why");
        assert!(text.contains("is ambiguous"), "{text}");
        assert!(text.contains("%2F"), "{text}");
        assert!(!text.contains(secret), "{url}: {text}");
        assert!(Webhook::open(settings.as_bytes(), &[], 1).is_err(), "{url}");
        // A reload to the ambiguous url is refused the same way, the old settings staying.
        let w = Webhook::open(br#"{"url":"https://a.example/"}"#, &[], 1).expect("opens");
        let refusal = w.refresh(settings.as_bytes(), &[], 2).expect_err(url);
        let text = refusal.text().expect("a refusal says why");
        assert!(text.contains("is ambiguous"), "{url}: {text}");
        assert!(!text.contains(secret), "{url}: {text}");
    }
    for url in [
        "https://u:p@siem.example/in",
        "https://tok%2Fen@siem.example/in",
        "https://siem.example/%40in",
    ] {
        let settings = json!({ "url": url }).to_string();
        assert!(Webhook::validate(settings.as_bytes()).is_ok(), "{url}");
    }
}

#[test]
fn serve_is_refused_saying_why_through_the_door() {
    let _turn = crate::wipe_probe::exclusive();
    use busbar_contract::abi::export::{ServeIn, ServeOut};
    use busbar_contract::abi::mechanism::call::{InHead, OutHead, Outcome};
    use busbar_contract::abi::mechanism::lifecycle::slot;
    use busbar_contract::abi::sdk::door::{blank_in, blank_out};
    use busbar_plugin_loader::dispatch::Frame;
    let (_dispatcher, plugin) = loaded_for_test(br#"{"url":"https://a.example/x"}"#);
    let c = plugin.call(
        busbar_contract::abi::export::slot::SERVE,
        &mut Frame::new(blank_in::<ServeIn>(), blank_out::<ServeOut>()),
    );
    assert_eq!(c.outcome, Outcome::Refused);
    assert_eq!(
        c.error.as_deref(),
        Some(busbar_contract::abi::sdk::export::NO_ROUTE.as_bytes())
    );
    let closed = plugin.call(
        slot::CLOSE,
        &mut Frame::new(blank_in::<InHead>(), blank_out::<OutHead>()),
    );
    assert_eq!(closed.outcome, Outcome::Ready);
}

#[test]
fn an_auth_header_that_cannot_be_built_is_refused_at_validation() {
    for (name, value) in [
        (":authority", "k"),
        ("Bad Name", "k"),
        ("Authorization", "Bearer s3cret\r\nX-Injected: 1"),
        ("Authorization", "Bearer s3cret\n"),
    ] {
        let instances = [(
            "w".to_string(),
            json!({"url": "https://a.example/", "auth_header": {"name": name, "value": value}}),
        )];
        let lines = check(CheckPhase::Instances, &instances);
        assert_eq!(lines.len(), 1, "{name:?}: {lines:?}");
        assert!(lines[0].contains("settings.auth_header"), "{}", lines[0]);
        assert!(
            lines[0].contains("targeting 'https://a.example' (#0)"),
            "{}",
            lines[0]
        );
        assert!(
            !lines[0].contains("s3cret"),
            "the value leaked: {}",
            lines[0]
        );
    }
    let ok = [(
        "w".to_string(),
        json!({"url": "https://a.example/", "auth_header": {"name": "Authorization", "value": "Bearer x"}}),
    )];
    assert!(check(CheckPhase::Instances, &ok).is_empty());
}

/// A reload that lands back on the settings a batch started under (A -> B -> A) is no reload for
/// that batch.
#[test]
fn a_reload_back_to_the_same_settings_does_not_cut_the_batch() {
    let w = Webhook::open(br#"{"url":"https://a.example/"}"#, &[], 1).expect("opens");
    let (settings, generation) = w.current();
    let mut at = Posting {
        settings,
        generation,
        offset: 0,
        issued: 0,
        exchange: None,
        bindings_pinned: false,
    };
    assert!(!w.reloaded_since(&mut at));
    w.refresh(br#"{"url":"https://b.example/"}"#, &[], 2)
        .expect("B");
    w.refresh(br#"{"url":"https://a.example/"}"#, &[], 3)
        .expect("A");
    assert!(
        !w.reloaded_since(&mut at),
        "A -> B -> A continues the batch"
    );
    w.refresh(br#"{"url":"https://b.example/"}"#, &[], 4)
        .expect("B");
    assert!(w.reloaded_since(&mut at), "a different target cuts it");
}

/// The settings a sealed [`Migrated`] carries, read back under the dev-only test kernel seal.
pub(crate) fn settings_of(answer: &Migrated) -> serde_json::Value {
    let seal = busbar_contract::caps::KernelSeal::acquire_for_kernel();
    serde_json::to_value(
        busbar_contract::abi::sdk::migrate::MigrationAnswer::from(answer.clone()).authoring(&seal),
    )
    .expect("migrated settings serialize")
}

/// The section `Migration` answers for `settings`, from 1.5.5.
fn migrated(settings: serde_json::Value) -> Migrated {
    Migration::migrate(settings, "1.5.5")
}

#[test]
fn migration_makes_a_zero_delivery_bound_explicit_and_is_idempotent() {
    let before = json!({
        "url": {"env":"WEBHOOK_URL"},
        "auth_header": {"name":"Authorization", "value":{"file":"/run/secrets/webhook"}},
        "max_inflight_deliveries":0,
        "delivery_timeout_secs":7,
        "unrelated":{"preserved":[1,2,3]}
    });
    let mut expected = before.clone();
    expected["max_inflight_deliveries"] = json!(1);
    let result = migrated(before);
    assert_eq!(settings_of(&result), expected);
    assert_eq!(result.report, vec![MIGRATED_ZERO_INFLIGHT.to_string()]);
    assert!(result.needs.is_empty());
    assert_eq!(
        migrated(settings_of(&result)),
        Migrated::unchanged(expected)
    );
}

#[test]
fn migration_preserves_omitted_positive_and_malformed_delivery_bounds() {
    for before in [
        json!({"url":"https://receiver.example/"}),
        json!({"url":"https://receiver.example/", "max_inflight_deliveries":1}),
        json!({"url":"https://receiver.example/", "max_inflight_deliveries":64}),
        json!({"url":"https://receiver.example/", "max_inflight_deliveries":null}),
        json!({"url":"https://receiver.example/", "max_inflight_deliveries":"0"}),
        json!({"url":"https://receiver.example/", "max_inflight_deliveries":-1}),
        json!(null),
        json!([]),
    ] {
        assert_eq!(migrated(before.clone()), Migrated::unchanged(before));
    }
}

#[test]
fn migration_combines_zero_bound_and_unsendable_header_corrections() {
    let result = migrated(json!({
        "url":"https://receiver.example/",
        "max_inflight_deliveries":0,
        "auth_header":{"name":"Bad Name", "value":"credential-canary"},
        "delivery_timeout_secs":7
    }));
    let expected = json!({"url":"https://receiver.example/", "max_inflight_deliveries":1, "delivery_timeout_secs":7});
    assert_eq!(settings_of(&result), expected);
    assert_eq!(
        result.report,
        vec![
            MIGRATED_ZERO_INFLIGHT.to_string(),
            REMOVED_AUTH_HEADER.to_string()
        ]
    );
    assert!(result.needs.is_empty());
    assert!(!result.report.join("\n").contains("credential-canary"));
    let instances = [("migrated".to_string(), settings_of(&result))];
    assert!(Webhook::validate(settings_of(&result).to_string().as_bytes()).is_ok());
    assert!(check(CheckPhase::Limits, &instances).is_empty());
    assert!(check(CheckPhase::Instances, &instances).is_empty());
    assert_eq!(
        migrated(settings_of(&result)),
        Migrated::unchanged(expected)
    );
}

/// Whether 1.6.0's validation refuses `settings` for their auth header.
fn auth_header_refused(settings: &serde_json::Value) -> bool {
    check(
        CheckPhase::Instances,
        &[("w".to_string(), settings.clone())],
    )
    .iter()
    .any(|l| l.contains("settings.auth_header"))
}

#[test]
fn an_auth_header_1_5_5_never_sent_is_removed_by_the_migration() {
    for (name, value) in [
        (":authority", "k"),
        ("Bad Name", "Bearer s3cret"),
        ("", "Bearer s3cret"),
        ("X-K\u{e9}y", "k"),
        ("Authorization:", "k"),
        ("Authorization", "Bearer s3cret\r\nX-Injected: 1"),
        ("Authorization", "Bearer s3cret\n"),
        ("Authorization", "Bearer \u{7f}"),
        ("Authorization", "Bearer \u{0}"),
        ("Host", "other.example"),
        ("content-length", "0"),
        ("Connection", "close"),
    ] {
        let before = json!({
            "url": "https://u:p@siem.example/in",
            "auth_header": {"name": name, "value": value},
            "delivery_timeout_secs": 5
        });
        assert!(auth_header_refused(&before), "{name:?}: {value:?}");
        let m = migrated(before);
        assert_eq!(
            settings_of(&m),
            json!({"url": "https://u:p@siem.example/in", "delivery_timeout_secs": 5}),
            "{name:?}: {value:?}"
        );
        let want = if is_framing(name) {
            let literal = format!(
                "removed settings.auth_header.name `{name}` is a framing/connection field the \
                 http framer states itself; 1.6.0 does not send it, which 1.6.0 refuses at \
                 validation and open"
            );
            assert_eq!(removed_framing_header(name), literal);
            literal
        } else {
            REMOVED_AUTH_HEADER.to_string()
        };
        assert_eq!(m.report, vec![want]);
        assert!(m.needs.is_empty());
        assert!(!auth_header_refused(&settings_of(&m)));
        assert!(Webhook::validate(settings_of(&m).to_string().as_bytes()).is_ok());
        assert!(Webhook::open(settings_of(&m).to_string().as_bytes(), &[], 1).is_ok());
    }
    assert!(REMOVED_AUTH_HEADER.starts_with("removed settings.auth_header"));
    assert!(REMOVED_AUTH_HEADER.ends_with("which 1.6.0 refuses at validation and open"));
}

/// The header's value may be a reference the kernel resolves (`auth_header.value` is a declared
/// secret field).
#[test]
fn a_referenced_value_is_judged_by_the_headers_name_alone() {
    let m = migrated(json!({
        "url": "https://siem.example/in",
        "auth_header": {"name": "Bad Name", "value": {"env": "WEBHOOK_TOKEN"}}
    }));
    assert_eq!(settings_of(&m), json!({"url": "https://siem.example/in"}));
    assert_eq!(m.report, vec![REMOVED_AUTH_HEADER.to_string()]);
    let kept = json!({
        "url": "https://siem.example/in",
        "auth_header": {"name": "Authorization", "value": {"env": "WEBHOOK_TOKEN"}}
    });
    assert_eq!(migrated(kept.clone()), Migrated::unchanged(kept));
}

/// Everything 1.6.0 does not refuse for its auth header passes through unchanged, with nothing to
/// report.
#[test]
fn a_section_1_6_0_does_not_refuse_for_its_header_is_unchanged() {
    for settings in [
        json!({"url": "https://siem.example/in", "auth_header": {"name": "Authorization", "value": "Bearer x"}}),
        json!({"url": "https://siem.example/in", "auth_header": {"name": "X-Api-Key", "value": "k\tv"}}),
        json!({"url": "https://siem.example/in", "auth_header": {"name": "x!#$%&'*+-.^_`|~1", "value": "caf\u{e9}"}}),
        json!({"url": "https://siem.example/in", "auth_header": {"name": "Authorization", "value": ""}}),
        json!({"url": "https://siem.example/in"}),
        json!({"url": "https://siem.example/in", "auth_header": null}),
        serde_json::Value::Null,
        json!("not a section"),
        json!({"url": "https://siem.example/in", "auth_header": {"name": "Bad Name", "value": "k"}, "bogus": 1}),
        json!({"auth_header": {"name": "Bad Name", "value": "k"}}),
        json!({"url": "https://siem.example/in", "auth_header": "Bearer s3cret"}),
    ] {
        assert!(!auth_header_refused(&settings), "{settings}");
        assert_eq!(
            migrated(settings.clone()),
            Migrated::unchanged(settings.clone()),
            "{settings}"
        );
    }
}

/// NO DECLARED CODE IS ONE THE CORE'S CATALOGUE HOLDS: the core at `.busbar-ref` (`BUSBAR_CHECKOUT`,
/// which plugin CI exports) is read for every `NAME = N, Class, ...` row of its own `diagnostics!`
/// table. (`docs/diagnostics.json` is the host page: core's codes plus every linked plugin's declared
/// codes, this exporter's included, so it cannot tell a collision from this plugin's own entry.)
#[test]
fn no_declared_code_is_one_the_core_catalogue_holds() {
    let busbar = std::env::var_os("BUSBAR_CHECKOUT").expect(
        "BUSBAR_CHECKOUT is unset: the core catalogue is busbar's at .busbar-ref (plugin-ci exports it)",
    );
    let path = std::path::PathBuf::from(busbar).join("crates/busbar-kernel/src/diagnostics/mod.rs");
    let catalog = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the core catalogue at {}: {e}", path.display()));
    let held: std::collections::BTreeSet<u64> = catalog
        .lines()
        .filter_map(|l| {
            let (name, rest) = l.trim().split_once(" = ")?;
            let (n, _) = rest.split_once(',')?;
            name.chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                .then(|| n.trim().parse().ok())
                .flatten()
        })
        .collect();
    assert!(
        !held.is_empty(),
        "no `code = N` row read from {}",
        path.display()
    );
    let declares: serde_json::Value = serde_json::from_str(DECLARES).unwrap();
    for d in declares["diagnostics"].as_array().unwrap() {
        let code = d["code"].as_u64().unwrap();
        assert!(
            !held.contains(&code),
            "BUSBAR-{code:04} ({}) is a code the core catalogue at {} already holds",
            d["slug"],
            path.display()
        );
    }
}

#[test]
fn a_formatted_prepared_or_webhook_carries_no_secret() {
    let w = Webhook::open(
        json!({
            "url": "https://ops:hunter2@siem.example/services/PATHSECRET?api_key=QUERYSECRET",
            "auth_header": {"name": "X-Api-Key", "value": "HEADERSECRET"}
        })
        .to_string()
        .as_bytes(),
        &[],
        1,
    )
    .expect("opens");
    let p = w.settings();

    let basic = "b3BzOmh1bnRlcjI=";
    for text in [
        format!("{p:?}"),
        format!("{p:#?}"),
        format!("{w:?}"),
        format!("{w:#?}"),
    ] {
        for secret in [
            "hunter2",
            "PATHSECRET",
            "QUERYSECRET",
            "HEADERSECRET",
            basic,
        ] {
            assert!(!text.contains(secret), "`{secret}` leaked: {text}");
        }
        assert!(text.contains("siem.example"), "the host is kept: {text}");
        assert!(
            text.contains("X-Api-Key"),
            "the header name is kept: {text}"
        );
    }

    let settings: &Settings = &p;
    for text in [format!("{settings:?}"), format!("{settings:#?}")] {
        for secret in ["hunter2", "PATHSECRET", "QUERYSECRET", "HEADERSECRET"] {
            assert!(!text.contains(secret), "`{secret}` leaked: {text}");
        }
    }
    let (request, _) = p.parts(b"{}");
    let text = format!("{request:?}");
    for secret in ["hunter2", "HEADERSECRET", basic] {
        assert!(!text.contains(secret), "`{secret}` leaked: {text}");
    }
}

#[test]
fn open_and_refresh_refuse_an_auth_header_that_cannot_be_sent() {
    let words = "settings: `auth_header` cannot be sent as an HTTP header";
    let bad = json!({"url": "https://a.example/", "auth_header": {"name": "A", "value": "tok\n"}});
    let bytes = bad.to_string();
    let r = Webhook::open(bytes.as_bytes(), &[], 1).expect_err("open refuses");
    assert_eq!(r.outcome(), Outcome::Failed);
    assert_eq!(r.text(), Some(words));
    let w = Webhook::open(br#"{"url":"https://a.example/"}"#, &[], 1).expect("opens");
    let r = w
        .refresh(bytes.as_bytes(), &[], 2)
        .expect_err("refresh refuses");
    assert_eq!(r.text(), Some(words));
    assert_eq!(w.settings().auth_header, None, "the old settings stay");

    assert_eq!(
        Webhook::validate(bytes.as_bytes())
            .expect_err("refused")
            .text(),
        Some(words)
    );
}

#[test]
fn a_framing_or_connection_header_is_refused() {
    for name in [
        "content-length",
        "Transfer-Encoding",
        "HOST",
        "connection",
        "te",
        "upgrade",
        "trailer",
        "keep-alive",
        "proxy-connection",
    ] {
        let words = format!(
            "settings.auth_header.name `{name}` is a framing/connection field the http framer \
             states itself; 1.6.0 does not send it"
        );
        assert_eq!(words, framing_words(name));
        let s = json!({"url": "https://a.example/", "auth_header": {"name": name, "value": "1"}});
        let lines = check(CheckPhase::Instances, &[("w".to_string(), s.clone())]);
        assert_eq!(lines.len(), 1, "{name}: {lines:?}");
        assert!(lines[0].contains("settings.auth_header"), "{}", lines[0]);
        let r = Webhook::open(s.to_string().as_bytes(), &[], 1).expect_err(name);
        assert_eq!(r.text(), Some(words.as_str()), "{name}");
    }
}

#[test]
fn a_reload_of_only_the_deadline_or_bound_does_not_cut_the_batch() {
    let w = Webhook::open(
        br#"{"url":"https://a.example/","auth_header":{"name":"K","value":"one"}}"#,
        &[],
        1,
    )
    .expect("opens");
    let (settings, generation) = w.current();
    let mut at = Posting {
        settings,
        generation,
        offset: 0,
        issued: 0,
        exchange: None,
        bindings_pinned: false,
    };
    w.refresh(
        br#"{"url":"https://a.example/","auth_header":{"name":"K","value":"one"},
             "delivery_timeout_secs":9,"max_inflight_deliveries":3}"#,
        &[],
        2,
    )
    .expect("timeout and bound only");
    assert!(
        !w.reloaded_since(&mut at),
        "a deadline/bound change cut the batch"
    );
    assert_eq!(
        w.settings().delivery_timeout_secs,
        9,
        "new deliveries use it"
    );
    assert_eq!(w.settings().parts(b"{}").0.timeout_ms, 9000);
    w.refresh(
        br#"{"url":"https://a.example/","auth_header":{"name":"K","value":"two"}}"#,
        &[],
        3,
    )
    .expect("credential");
    assert!(w.reloaded_since(&mut at), "a credential change cuts it");
}

#[test]
fn a_finding_is_numbered_by_the_configured_position() {
    let instances = [
        ("a".to_string(), json!({"bogus": 1})),
        (
            "b".to_string(),
            json!({"url": "https://b.example/", "delivery_timeout_secs": 0}),
        ),
    ];
    let lines = check(CheckPhase::Instances, &instances);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("export.a:"), "{lines:?}");
    assert!(lines[1].contains("(#1)"), "{lines:?}");
}

#[test]
fn leading_controls_and_spaces_are_normalized_in_the_diagnostic_target() {
    let refused = ConnFailure::Refused("destination refused".into());
    for url in [
        " https://10.0.0.5/hook",
        "\u{1}\u{1f}  HTTPS://10.0.0.5/hook",
    ] {
        assert_eq!(
            refusal_words(url, None, &refused),
            "settings.url 'https://10.0.0.5/***': destination refused"
        );
    }
}

#[test]
fn every_host_refusal_retains_its_scrubbed_reason() {
    use busbar_contract::conn::ConnError;
    let url = "https://ops:hunter2@siem.example/services/PATHSECRET?k=QUERYSECRET";
    for reason in [
        ConnError::UndeclaredNeed.text(),
        ConnError::Refused.text(),
        "destination denied by operator policy",
    ] {
        let refused = ConnFailure::Refused(format!("{reason} (for {url})"));
        let words = refusal_words(url, None, &refused);
        assert!(words.starts_with("settings.url '"), "{words}");
        assert!(words.contains(reason), "{words}");
        assert!(!words.contains("SSRF"), "{words}");
        assert!(!words.contains("observability."), "{words}");
        for secret in ["hunter2", "PATHSECRET", "QUERYSECRET"] {
            assert!(!words.contains(secret), "`{secret}` leaked: {words}");
        }
    }
}

#[test]
fn delivery_bound_validity_is_independent_of_siblings() {
    let zero = (
        "zero".to_string(),
        json!({"url":"https://a.example/", "max_inflight_deliveries":0}),
    );
    let positive = (
        "positive".to_string(),
        json!({"url":"https://b.example/", "max_inflight_deliveries":1}),
    );
    let expected = vec!["export.zero: settings.max_inflight_deliveries must be >= 1".to_string()];
    assert_eq!(
        check(CheckPhase::Limits, std::slice::from_ref(&zero)),
        expected
    );
    assert_eq!(
        check(CheckPhase::Limits, &[zero.clone(), positive.clone()]),
        expected
    );
    assert_eq!(
        check(CheckPhase::Limits, &[positive.clone(), zero]),
        expected
    );
    assert!(check(CheckPhase::Limits, &[positive]).is_empty());
}

#[test]
fn a_reload_of_the_target_mid_batch_drops_the_rest_once() {
    let batch = b"{\"n\":1}\n{\"n\":2}\n\n{\"n\":3}\n";
    let w = Webhook::open(br#"{"url":"https://a.example/"}"#, &[], 1).expect("opens");
    let (settings, generation) = w.current();
    let mut at = Posting {
        settings,
        generation,
        offset: 0,
        issued: 0,
        exchange: None,
        bindings_pinned: false,
    };

    let (first, next) = next_line(batch, at.offset).expect("line 1");
    assert_eq!(first, b"{\"n\":1}");
    w.refresh(br#"{"url":"https://b.example/"}"#, &[], 2)
        .expect("the reload");

    assert_eq!(at.settings.url, "https://a.example/");

    let got = logged(|| assert!(w.cut_by_reload(&mut at, &batch[next..])));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(field(&got[0], "diag"), "BUSBAR-7109");
    assert_eq!(field(&got[0], "level"), "WARN");
    assert_eq!(field(&got[0], "dropped"), "2");
    assert_eq!(field(&got[0], "webhook_url"), "\"https://a.example\"");
    // The last line never raises it, reload or not: put the posting back on the pre-reload
    // generation so the reload is still news to it, and nothing remains to drop.
    at.generation = generation;
    let (_, after_two) = next_line(batch, next).expect("line 2");
    let (_, end) = next_line(batch, after_two).expect("line 3");
    let got = logged(|| assert!(!w.cut_by_reload(&mut at, &batch[end..])));
    assert_eq!(got.len(), 0, "{got:?}");
}

#[test]
fn only_an_explicit_ticket_binding_capability_preserves_a_reloaded_batch() {
    use busbar_contract::abi::mechanism::extensions;

    for capability in [
        None,
        Some(&b""[..]),
        Some(&b"0"[..]),
        Some(&b"1"[..]),
        Some(&b"2"[..]),
    ] {
        let encoded = capability
            .map(|value| extensions::encode(&[(TICKET_BINDINGS, value)]))
            .unwrap_or_default();
        let w = Webhook::open(
            br#"{"url":"https://a.example/","auth_header":{"name":"X-Api-Key","value":"old"}}"#,
            &[],
            1,
        )
        .unwrap();
        let (settings, generation) = w.current();
        let mut at = Posting {
            settings,
            generation,
            offset: 0,
            issued: 0,
            exchange: None,
            bindings_pinned: pinned_ticket_bindings(&encoded),
        };
        w.refresh(
            br#"{"url":"https://b.example/","auth_header":{"name":"X-Api-Key","value":"new"}}"#,
            &[],
            2,
        )
        .unwrap();
        let pinned = capability == Some(&b"1"[..]);
        assert_eq!(w.cut_by_reload(&mut at, b"{\"line\":2}\n"), !pinned);
        assert_eq!(at.settings.url, "https://a.example/");
        assert_eq!(
            at.settings.auth_header.as_ref().unwrap().value.as_str(),
            "old"
        );
        assert_eq!(w.settings().url, "https://b.example/");
    }
}

/// `next_line` skips blank lines and answers the offset past the line it returns.
#[test]
fn next_line_skips_blank_lines_and_keeps_the_offset() {
    let batch = b"\n\na\n\nbc\n";
    assert_eq!(next_line(batch, 0), Some((&b"a"[..], 4)));
    assert_eq!(next_line(batch, 4), Some((&b"bc"[..], 8)));
    assert_eq!(next_line(batch, 8), None);
    assert_eq!(next_line(b"tail", 0), Some((&b"tail"[..], 5)));
    assert_eq!(next_line(b"", 0), None);
}

#[test]
fn a_credential_looking_key_in_auth_header_never_reaches_the_refusal_or_the_log() {
    let settings = json!({
        "url": "https://a.example/",
        "auth_header": {"name": "A", "value": "v", "Bearer tok": 1}
    });
    let bytes = settings.to_string();
    let got = logged(|| {
        let r = refused(settings.clone());
        assert!(
            !r.contains("Bearer tok"),
            "the key reached the refusal: {r}"
        );
        assert!(r.starts_with("settings: unknown field "), "{r}");
        for r in [
            Webhook::open(bytes.as_bytes(), &[], 1).expect_err("open refuses"),
            Webhook::open(br#"{"url":"https://a.example/"}"#, &[], 1)
                .expect("opens")
                .refresh(bytes.as_bytes(), &[], 2)
                .expect_err("refresh refuses"),
        ] {
            let text = r.text().expect("says why");
            assert!(!text.contains("Bearer tok"), "{text}");
        }
    });
    assert!(!all_text(&got).contains("Bearer tok"), "{got:?}");
}

#[test]
fn the_settings_schema_bounds_are_the_ones_check_enforces() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../settings.schema.json")).expect("JSON");
    let p = &schema["properties"];
    assert_eq!(p["delivery_timeout_secs"]["minimum"], 1);
    assert_eq!(p["delivery_timeout_secs"]["maximum"], MAX_DURATION_SECS);
    assert_eq!(p["max_inflight_deliveries"]["minimum"], 1);
    assert_eq!(p["max_inflight_deliveries"]["maximum"], MAX_PERMITS as u64);
}

/// KIND 1: `validate` refuses exactly what `open` refuses: an `auth_header` that cannot be sent as
/// an HTTP header.
#[test]
fn validate_refuses_an_auth_header_that_open_refuses() {
    let settings =
        json!({"url": "https://a.example/", "auth_header": {"name": "Authorization", "value": "tok\n"}})
            .to_string();
    let opened = Webhook::open(settings.as_bytes(), &[], 1).expect_err("open refuses");
    let validated = Webhook::validate(settings.as_bytes()).expect_err("validate refuses");
    assert_eq!(validated.text(), opened.text());
    assert!(!validated.text().unwrap().contains("tok"));
}

/// validate and open refuse a delivery_timeout_secs of 0 (every delivery would time out
/// immediately) and one above the 30-year ceiling.
#[test]
fn validate_refuses_out_of_range_delivery_timeout() {
    let zero = refused(json!({"url": "https://a.example/", "delivery_timeout_secs": 0}));
    assert!(zero.contains("delivery_timeout_secs"), "{zero}");
    assert!(zero.contains(">= 1"), "{zero}");

    let huge = refused(json!({"url": "https://a.example/", "delivery_timeout_secs": 946080001u64}));
    assert!(huge.contains("delivery_timeout_secs"), "{huge}");
    assert!(huge.contains("ceiling"), "{huge}");

    // The boundary value is accepted.
    assert!(Webhook::validate(
        json!({"url": "https://a.example/", "delivery_timeout_secs": 946080000u64})
            .to_string()
            .as_bytes()
    )
    .is_ok());
}

/// validate and open refuse a URL that does not parse and is not caught by the ambiguous-URL
/// check (no `@`).
#[test]
fn validate_refuses_an_unparsable_url() {
    // A URL with an invalid IPv6 host fails WHATWG parsing and has no '@'.
    let text = refused(json!({"url": "https://[::gg]/hook"}));
    assert!(text.contains("url"), "{text}");
    assert!(text.contains("not a valid URL"), "{text}");
}

/// KIND 2: a host failure text echoing the request's credentials (the Basic value, its token, the
/// auth header's value) is scrubbed of them.
#[test]
fn a_failure_echoing_the_requests_credentials_logs_none_of_them() {
    let url = "https://alice:s3cret@hooks.example/in";
    use base64::Engine as _;
    let token = base64::engine::general_purpose::STANDARD.encode("alice:s3cret");
    let header = "HDRSECRET9c1";
    let got = logged(|| {
        report(
            url,
            Some(header),
            Err(ConnFailure::Failed(format!(
                "echoed Authorization: Basic {token} and x-key: {header}"
            ))),
        );
    });
    let text = all_text(&got);
    assert_eq!(got.len(), 1, "{got:?}");
    for secret in [token.as_str(), "Basic ", header, "s3cret"] {
        assert!(!text.contains(secret), "{secret}: {text}");
    }
}

/// KIND 3 (D1): a URL that does not parse is read by hand: an `@` after its host is refused.
#[test]
fn an_unparsable_url_with_an_at_after_its_host_is_ambiguous() {
    let url = "https://svc:pa/ss@siem.example/in";
    assert!(url::Url::parse(url).is_err());
    let refusal = ambiguous_url(url).expect("ambiguous");
    assert!(refusal.contains("is ambiguous"), "{refusal}");
    assert!(!refusal.contains("pa/ss"), "{refusal}");
    let settings = json!({ "url": url }).to_string();
    assert!(Webhook::validate(settings.as_bytes()).is_err());
    assert!(ambiguous_url("https://svc:pa/ss/siem.example/in").is_none());
}

/// The ambiguous-url refusal shows only `<scheme>:***`: the parser's host of an ambiguous url is the
/// front of the credential.
#[test]
fn the_ambiguous_url_refusal_never_echoes_the_path_or_query() {
    for url in [
        "https://tok/en@siem.example/services/CANARYPATH?key=CANARYQUERY",
        "https://svc:pa/ss@siem.example:8443/services/CANARYPATH?key=CANARYQUERY",
    ] {
        let refusal = ambiguous_url(url).expect(url);
        for canary in ["CANARYPATH", "CANARYQUERY", "tok", "pa/ss"] {
            assert!(!refusal.contains(canary), "{canary}: {refusal}");
        }
        assert!(
            refusal.contains("url `https:***` is ambiguous"),
            "{refusal}"
        );
    }
}

#[test]
fn a_slashless_or_unparsed_url_never_echoes_a_credential() {
    let refused = ConnFailure::Refused("destination refused".into());
    for (url, secrets) in [
        (
            "https:user:pass@host/x?k=SECRET",
            &["user", "pass", "SECRET"][..],
        ),
        ("https:svc-token/abc@host/x", &["svc-token", "abc"][..]),
        ("https:svc:pa/ss@host/x", &["svc:", "pa/ss"][..]),
        (
            "https:svc:hunter2@siem.example/hook?next=https://x",
            &["hunter2"][..],
        ),
        (
            "https://h/hook?to=ops@corp.com&key=SECRET",
            &["ops", "corp", "SECRET"][..],
        ),
        ("https://svc:pa/ss@host/x", &["svc:", "pa/ss"][..]),
        ("http:svc-token/abc@host/x", &["svc-token", "abc"][..]),
        (
            "ftp:svc-token@host/x?k=SECRET",
            &["svc-token", "SECRET"][..],
        ),
        (
            "https://bad host:99999/x@y?k=SECRET",
            &["SECRET", "bad host"][..],
        ),
    ] {
        let mut lines = vec![
            refusal_words(url, None, &refused),
            log_target(url).to_string(),
        ];
        let settings = json!({ "url": url }).to_string();
        let verdict = Webhook::validate(settings.as_bytes());
        if let Err(r) = &verdict {
            lines.push(r.text().expect("a refusal says why").to_string());
        }
        if url::Url::parse(url).is_err() {
            let text = ambiguous_url(url).expect(url);
            assert!(
                text.contains("url `https:***` is ambiguous")
                    || text.contains("url `***` is ambiguous"),
                "{url}: {text}"
            );
            assert!(verdict.is_err(), "{url} is refused");
        }
        let instance = json!({ "url": url, "delivery_timeout_secs": 0,
            "auth_header": {"name": "Bad Name", "value": "x"} });
        lines.extend(check(CheckPhase::Instances, &[("w".to_string(), instance)]));
        for line in &lines {
            for s in secrets {
                assert!(!line.contains(s), "{url}: `{s}` in {line}");
            }
        }
    }
}

#[test]
fn a_framing_auth_header_name_is_refused_in_true_words() {
    for name in [
        "Host",
        "content-length",
        "Transfer-Encoding",
        "proxy-connection",
    ] {
        let say = format!(
            "settings.auth_header.name `{name}` is a framing/connection field the http framer \
             states itself; 1.6.0 does not send it"
        );
        let s = json!({"url": "https://a.example/", "auth_header": {"name": name, "value": "1"}});
        let bytes = s.to_string();
        assert_eq!(
            Webhook::open(bytes.as_bytes(), &[], 1)
                .expect_err(name)
                .text(),
            Some(say.as_str()),
            "{name}"
        );
        assert_eq!(
            Webhook::validate(bytes.as_bytes()).expect_err(name).text(),
            Some(say.as_str()),
            "{name}"
        );
        let lines = check(CheckPhase::Instances, &[("w".to_string(), s.clone())]);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&say), "{name}: {}", lines[0]);
        assert!(!lines[0].contains("not a valid"), "{name}: {}", lines[0]);
        let m = migrated(s);
        assert_eq!(m.report.len(), 1, "{name}");
        assert!(m.report[0].contains(&say), "{name}: {}", m.report[0]);
        assert!(
            !m.report[0].contains("not a valid"),
            "{name}: {}",
            m.report[0]
        );
    }

    let bad =
        json!({"url": "https://a.example/", "auth_header": {"name": "Bad Name", "value": "1"}});
    let m = migrated(bad);
    assert_eq!(m.report, vec![REMOVED_AUTH_HEADER.to_string()]);
}

#[test]
fn an_ambiguous_echo_shows_only_an_http_or_https_scheme() {
    for url in ["admin:secret@host/x", "ftp:svc/tok@host/x?k=SECRET"] {
        let refusal = ambiguous_url(url).expect(url);
        assert!(
            refusal.contains("url `***` is ambiguous"),
            "{url}: {refusal}"
        );
        assert!(
            !refusal.contains("admin") && !refusal.contains("ftp"),
            "{refusal}"
        );
        assert_eq!(log_target(url).to_string(), "***", "{url}");
    }
    assert!(ambiguous_url("HTTP:tok/en@host/x")
        .expect("ambiguous")
        .contains("url `HTTP:***` is ambiguous"));
}

/// Load the actual webhook through the production dispatcher for ABI operation tests.
fn loaded_for_test(
    settings: &[u8],
) -> (
    Arc<busbar_plugin_loader::dispatch::Dispatcher>,
    busbar_plugin_loader::dispatch::Plugin<busbar_plugin_loader::dispatch::kinds::export::Export>,
) {
    use busbar_contract::abi::{
        mechanism::{
            call::Blob,
            lifecycle::{self, OpenIn, OpenOut},
        },
        sdk::door::{blank_in, blank_out},
    };
    use busbar_plugin_loader::dispatch::{
        self, Bind, ConnTable, DispatchConfig, Dispatcher, Frame, LinkedRow, NoSink,
    };
    let d = Arc::new(Dispatcher::new(
        DispatchConfig::default(),
        busbar_contract::services::test_caller_binding(),
    ));
    let row = LinkedRow::of(crate::door).expect("actual webhook statement");
    let p = dispatch::load_linked(
        &row,
        Bind {
            instance: Arc::from("unit-door"),
            max_inflight_cap: 64,
            sink: Arc::new(NoSink),
            dispatcher: d.adopter(),
            conns: ConnTable::Probe,
        },
    )
    .expect("load webhook");
    let mut input: OpenIn = blank_in();
    input.settings = Blob {
        ptr: settings.as_ptr(),
        len: settings.len(),
        fmt: busbar_contract::abi::mechanism::call::BLOB_JSON,
        flags: 0,
    };
    input.generation = 1;
    assert_eq!(
        p.call(
            lifecycle::slot::OPEN,
            &mut Frame::new(input, blank_out::<OpenOut>())
        )
        .outcome,
        Outcome::Ready
    );
    (d, p)
}

/// A `url` written as a reference (`{env:}`, `{file:}`, `{module:}`: a declared reference field) is
/// what `--migrate-config` hands the migration, unresolved: the header is judged all the same.
#[test]
fn a_referenced_url_does_not_keep_the_migration_from_removing_the_header() {
    let m = migrated(json!({
        "url": {"env": "WEBHOOK_URL"},
        "auth_header": {"name": "Bad Name", "value": "k"}
    }));
    assert_eq!(settings_of(&m), json!({"url": {"env": "WEBHOOK_URL"}}));
    assert_eq!(m.report, vec![REMOVED_AUTH_HEADER.to_string()]);
    let framing = migrated(json!({
        "url": {"file": "/run/secrets/webhook-url"},
        "auth_header": {"name": "Connection", "value": "close"}
    }));
    assert_eq!(
        settings_of(&framing),
        json!({"url": {"file": "/run/secrets/webhook-url"}})
    );
    assert_eq!(framing.report, vec![removed_framing_header("Connection")]);
    let kept = json!({
        "url": {"env": "WEBHOOK_URL"},
        "auth_header": {"name": "Authorization", "value": "k"}
    });
    assert_eq!(migrated(kept.clone()), Migrated::unchanged(kept));
}

/// A whole header line pasted into `auth_header.name` (credential and all) is not a token, so the
/// instance check flags it, without repeating the name.
#[test]
fn a_header_line_pasted_into_the_name_never_reaches_the_check_finding() {
    let lines = check(
        CheckPhase::Instances,
        &[(
            "w".to_string(),
            json!({
                "url": "https://a.example/",
                "auth_header": {"name": format!("Authorization: Bearer {CANARY}"), "value": ""}
            }),
        )],
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("settings.auth_header"), "{}", lines[0]);
    assert!(!lines[0].contains(CANARY), "the name leaked: {}", lines[0]);
}

/// The settings error itself (whose message is freed unwiped) never holds the text of a mistyped
/// header or an unknown header key; every other shape reads in serde's own words, as derived.
#[test]
fn a_refused_auth_header_error_never_holds_the_text_it_refused() {
    let error = |settings: serde_json::Value| {
        <Settings as serde::Deserialize>::deserialize(&settings)
            .map(|_| ())
            .expect_err("refused")
            .to_string()
    };
    let url = "https://a.example/";
    for (settings, want) in [
        (
            json!({"url": url, "auth_header": format!("Bearer {CANARY}")}),
            "invalid type: string \"***\", expected struct ExportAuthHeader",
        ),
        (
            json!({"url": url, "auth_header": {"name": "A", "value": "v", "Bearer CANARY7f2a9e": 1}}),
            "unknown field `***`, expected `name` or `value`",
        ),
        (
            json!({"url": url, "auth_header": 5}),
            "invalid type: integer `5`, expected struct ExportAuthHeader",
        ),
        (
            json!({"url": url, "auth_header": {"name": 5, "value": "v"}}),
            "invalid type: number, expected a string",
        ),
        (
            json!({"url": url, "auth_header": {"name": "A"}}),
            "missing field `value`",
        ),
        (
            json!({"url": url, "auth_header": {"value": "v"}}),
            "missing field `name`",
        ),
        (
            json!({"url": url, "auth_header": ["A"]}),
            "invalid length 1, expected struct ExportAuthHeader with 2 elements",
        ),
    ] {
        let got = error(settings.clone());
        assert!(!got.contains(CANARY), "{settings}: {got}");
        assert!(got.starts_with(want), "{settings}: {got}");
    }
    let s: Settings = serde_json::from_value(json!({
        "url": url,
        "auth_header": {"name": "Authorization", "value": "Bearer x"}
    }))
    .expect("a header object reads");
    let h = s.auth_header.as_ref().expect("the header");
    assert_eq!(
        (h.name.as_str(), h.value.as_str()),
        ("Authorization", "Bearer x")
    );
    let seq: Settings = serde_json::from_value(json!({"url": url, "auth_header": ["A", "v"]}))
        .expect("the derived sequence form still reads");
    assert_eq!(seq.auth_header.as_ref().map(|h| h.name.as_str()), Some("A"));
}

/// Production sources carry no test code: a `#[cfg(test)]` there only declares a side-file module
/// by `#[path = ...]`, so the test build compiles the same function bodies the shipped build does.
#[test]
fn production_sources_hold_no_inline_test_code() {
    for (file, text) in [
        ("lib.rs", include_str!("lib.rs")),
        ("config.rs", include_str!("config.rs")),
        ("owners.rs", include_str!("owners.rs")),
        ("redact.rs", include_str!("redact.rs")),
        ("wipe_probe_off.rs", include_str!("wipe_probe_off.rs")),
    ] {
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        for (at, line) in lines.iter().enumerate() {
            if !(line.starts_with("#[") && line.contains("test")) || line.starts_with("#[path") {
                continue;
            }
            let attributes: Vec<&&str> = lines[at + 1..]
                .iter()
                .take_while(|l| l.starts_with("#["))
                .collect();
            let item = lines.get(at + 1 + attributes.len()).copied().unwrap_or("");
            assert!(
                attributes.iter().any(|a| a.starts_with("#[path")) && item.starts_with("mod "),
                "{file}:{}: a test-gated item that is not a #[path] module declaration",
                at + 1
            );
        }
    }
}

/// The advertised schema covers production parser compatibility and the later per-instance
/// deadline checks. The cross-instance minimum is deliberately tested with a positive sibling.
#[test]
fn settings_schema_matches_lifecycle() {
    use crate::{SETTINGS_SCHEMA, STATEMENT};
    use busbar_contract::abi::mechanism::call::BLOB_JSON;
    let blob = &STATEMENT.settings_schema;
    assert_eq!(blob.fmt, BLOB_JSON);
    assert_eq!(blob.flags, 0);
    assert_eq!(blob.ptr, SETTINGS_SCHEMA.as_ptr());
    assert_eq!(blob.len, SETTINGS_SCHEMA.len());
    let bytes = SETTINGS_SCHEMA;
    assert_eq!(bytes, include_bytes!("../settings.schema.json"));
    let schema: serde_json::Value = serde_json::from_slice(bytes).expect("schema JSON");
    let validator = settings_profile::validator(&schema).expect("valid JSON Schema");

    let defaults =
        Webhook::open(br#"{"url":"https://a.example/"}"#, &[], 1).expect("defaults open");
    assert_eq!(
        schema["properties"]["max_inflight_deliveries"]["default"],
        defaults.settings().max_inflight_deliveries
    );
    assert_eq!(
        schema["properties"]["delivery_timeout_secs"]["default"],
        defaults.settings().delivery_timeout_secs
    );
    for (settings, accepted) in [
        (json!({"url":"https://a.example/"}), true),
        (
            json!({"url":"https://a.example/", "auth_header":null}),
            true,
        ),
        (
            json!({"url":"https://a.example/", "auth_header":["Authorization","Bearer x"]}),
            true,
        ),
        (
            json!({"url":"https://a.example/", "auth_header":{"name":"X-Key","value":"x\ty"}}),
            true,
        ),
        (
            json!({"url":"https://a.example/", "max_inflight_deliveries":0}),
            false,
        ),
        (
            json!({"url":"https://a.example/", "delivery_timeout_secs":MAX_DURATION_SECS}),
            true,
        ),
        (json!({}), false),
        (json!({"url":null}), false),
        (json!({"url":"https://a.example/", "extra":true}), false),
        (
            json!({"url":"https://a.example/", "auth_header":{"name":"X-Key"}}),
            false,
        ),
        (
            json!({"url":"https://a.example/", "auth_header":{"name":"X-Key","value":"x", "extra":true}}),
            false,
        ),
        (
            json!({"url":"https://a.example/", "auth_header":["X-Key"]}),
            false,
        ),
        (
            json!({"url":"https://a.example/", "auth_header":{"name":"","value":"x"}}),
            false,
        ),
        (
            json!({"url":"https://a.example/", "auth_header":{"name":"HOST","value":"x"}}),
            false,
        ),
        (
            json!({"url":"https://a.example/", "auth_header":{"name":"X-Key","value":"x\ny"}}),
            false,
        ),
        (
            json!({"url":"https://a.example/", "max_inflight_deliveries":-1}),
            false,
        ),
        (
            json!({"url":"https://a.example/", "delivery_timeout_secs":0}),
            false,
        ),
        (
            json!({"url":"https://a.example/", "delivery_timeout_secs":MAX_DURATION_SECS + 1}),
            false,
        ),
    ] {
        assert_eq!(
            validator.is_valid(&settings),
            accepted,
            "schema: {settings}"
        );
        // Schema and per-instance checks agree even when a valid sibling is present.
        let instances = [
            ("w".to_string(), settings.clone()),
            ("sibling".to_string(), json!({"url":"https://b.example/"})),
        ];
        let runtime_accepts = Webhook::validate(settings.to_string().as_bytes()).is_ok()
            && check(CheckPhase::Limits, &instances).is_empty()
            && check(CheckPhase::Instances, &instances).is_empty();
        assert_eq!(runtime_accepts, accepted, "lifecycle/check: {settings}");
    }
    for (reference, accepted) in [
        (json!({"env":"WEBHOOK_VALUE"}), true),
        (json!({"file":"/run/secrets/webhook-value"}), true),
        (
            json!({"module":"vault", "settings":{"key":"webhook"}}),
            true,
        ),
        (json!({"env":" "}), false),
        (json!({"module":""}), false),
        (json!({"env":"X", "file":"Y"}), false),
    ] {
        let settings = json!({"url":reference.clone(),
            "auth_header":{"name":"Authorization", "value":reference}});
        assert_eq!(
            validator.is_valid(&settings),
            accepted,
            "reference schema: {settings}"
        );
        let resolved = settings_resolution::resolve(
            settings.to_string().as_bytes(),
            NAME,
            &["auth_header.value".to_string()],
            &["url".to_string()],
            |_| Ok("https://a.example/".to_string()),
        );
        assert_eq!(
            resolved.is_ok_and(|bytes| Webhook::validate(&bytes).is_ok()),
            accepted,
            "resolved lifecycle: {settings}"
        );
    }
}

#[test]
fn settings_schema_integer_tokens_match_native_parser() {
    let schema: serde_json::Value =
        serde_json::from_slice(include_bytes!("../settings.schema.json")).unwrap();
    let profile = settings_profile::validator(&schema).unwrap();
    let standard = jsonschema::validator_for(&schema).unwrap();
    let accepts = |text: &str, value: &serde_json::Value| {
        // The published numeric bounds include deployment checks. A positive
        // sibling preserves the documented per-instance zero concurrency case.
        let instances = [
            ("w".to_string(), value.clone()),
            ("sibling".to_string(), json!({"url":"https://b.example/"})),
        ];
        Webhook::validate(text.as_bytes()).is_ok()
            && check(CheckPhase::Limits, &instances).is_empty()
            && check(CheckPhase::Instances, &instances).is_empty()
    };
    assert_eq!(schema["x-busbar-settings-profile"], "integer-token-v1");
    for (pointer, template, integer, kind) in [
        (
            r#"/properties/max_inflight_deliveries"#,
            r#"{"url":"https://a.example/","max_inflight_deliveries":TOKEN}"#,
            "1",
            "unsigned",
        ),
        (
            r#"/properties/delivery_timeout_secs"#,
            r#"{"url":"https://a.example/","delivery_timeout_secs":TOKEN}"#,
            "1",
            "unsigned",
        ),
    ] {
        assert_eq!(
            schema.pointer(pointer).unwrap()["x-busbar-integer-token"],
            kind
        );
        for (token, accepted) in [
            (integer.to_string(), true),
            (format!("{integer}.0"), false),
            (format!("{integer}e0"), false),
            (format!("{integer}E+0"), false),
        ] {
            let text = template.replace("TOKEN", &token);
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert!(
                standard.is_valid(&value),
                "standard mathematical integer: {text}"
            );
            assert_eq!(profile.is_valid(&value), accepted, "profile: {text}");
            assert_eq!(accepts(&text, &value), accepted, "native: {text}");
        }
        // Do not infer signed negative-zero behavior from a regular expression:
        // the profile must agree with the actual lifecycle parser.
        for token in [
            "null",
            "0",
            "-0",
            "-0.0",
            "0e0",
            "-1",
            "18446744073709551616",
        ] {
            let text = template.replace("TOKEN", token);
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(
                profile.is_valid(&value),
                accepts(&text, &value),
                "native sign/range: {text}"
            );
        }
    }
}

#[cfg(test)]
#[path = "loader_ownership_tests.rs"]
mod loader_ownership_tests;

/// W9: the delivery walk (`next_line` per line, then `cut_by_reload` on the
/// rest) inspects each byte of the batch once, not each line twice.
#[test]
fn webhook_scans_each_line_once() {
    let line = format!("{{\"pad\":\"{}\"}}\n", "x".repeat(1012));
    let batch = line.repeat(16).into_bytes();
    let w = Webhook::open(br#"{"url":"https://a.example/"}"#, &[], 1).expect("opens");
    let (settings, generation) = w.current();
    let mut at = Posting {
        settings,
        generation,
        offset: 0,
        issued: 0,
        exchange: None,
        bindings_pinned: false,
    };
    crate::wipe_probe::take_scanned();
    let mut lines = 0;
    while let Some((_, next)) = next_line(&batch, at.offset) {
        lines += 1;
        at.offset = next;
        if w.cut_by_reload(&mut at, &batch[next.min(batch.len())..]) {
            break;
        }
    }
    assert_eq!(lines, 16);
    let scanned = crate::wipe_probe::take_scanned();
    assert!(
        scanned <= batch.len() + 16,
        "a {}-byte batch of 16 lines inspected {scanned} bytes",
        batch.len()
    );
}
