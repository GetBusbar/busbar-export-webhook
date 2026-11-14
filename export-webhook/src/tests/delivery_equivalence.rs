// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The delivery loop's work-once forms hold to the forms they replace: the line split, the
//! "a line remains" test, the scrub from the cuts worked out once, and the report through the
//! prepared settings.

use super::*;

/// The line split as it was: a byte-by-byte search for each line break.
fn next_line_by_bytes(batch: &[u8], from: usize) -> Option<(&[u8], usize)> {
    let mut start = from;
    while start < batch.len() {
        let end = batch[start..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(batch.len(), |i| start + i);
        if end > start {
            return Some((&batch[start..end], end + 1));
        }
        start = end + 1;
    }
    None
}

/// A tiny deterministic generator (no new dependency).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next()).unwrap_or(0) % n
    }
}

#[test]
fn the_line_split_and_the_remaining_line_test_match_the_byte_search() {
    // Every batch of up to 10 bytes over `a`, `\n` (and a multi-byte UTF-8 byte), from every offset.
    let alphabet = [b'a', b'\n', 0xC3];
    for len in 0..=10u32 {
        for code in 0..3usize.pow(len) {
            let mut c = code;
            let batch: Vec<u8> = (0..len)
                .map(|_| {
                    let b = alphabet[c % 3];
                    c /= 3;
                    b
                })
                .collect();
            for from in 0..=batch.len() + 1 {
                assert_eq!(
                    next_line(&batch, from),
                    next_line_by_bytes(&batch, from),
                    "{batch:?} from {from}"
                );
            }
            assert_eq!(
                has_line(&batch),
                next_line_by_bytes(&batch, 0).is_some(),
                "{batch:?}"
            );
        }
    }
    // Long lines, where the vectorised search takes its wide path.
    let mut rng = Lcg(7);
    for _ in 0..200 {
        let batch: Vec<u8> = (0..rng.below(3000))
            .map(|_| if rng.below(97) == 0 { b'\n' } else { b'x' })
            .collect();
        let mut from = 0;
        loop {
            let got = next_line(&batch, from);
            assert_eq!(got, next_line_by_bytes(&batch, from));
            assert_eq!(has_line(&batch[from.min(batch.len())..]), got.is_some());
            match got {
                Some((_, next)) => from = next,
                None => break,
            }
        }
    }
}

#[test]
fn a_line_reported_through_the_prepared_settings_is_the_reported_line() {
    let answers = || {
        [
            Ok(ExchangeResponse {
                status: 503,
                ..ExchangeResponse::default()
            }),
            Ok(ExchangeResponse {
                status: 204,
                ..ExchangeResponse::default()
            }),
            Err(ConnFailure::Failed(
                "error sending request for url (https://user:pa%40ss@siem.example.com/hook/path): \
                 Bearer s3cr3t-token-value"
                    .into(),
            )),
            Err(ConnFailure::Failed(String::new())),
            Err(ConnFailure::Fault),
        ]
    };
    let targets: &[(&str, Option<&str>)] = &[
        ("https://a.example/", None),
        ("https://siem.example.com/ingest/v1?token=abc123", None),
        (
            "https://user:pa%40ss@siem.example.com/hook/path",
            Some("Bearer s3cr3t-token-value"),
        ),
        ("https://*:*@h.example/*?*", Some("*")),
        ("not a url", Some("Bearer ")),
        ("https:svc:pa/ss@siem/x", None),
    ];
    for (url, header) in targets {
        let mut section = serde_json::json!({ "url": url });
        if let Some(value) = header {
            section["auth_header"] = serde_json::json!({ "name": "x-key", "value": value });
        }
        let prepared = Prepared::new(settings(section));
        for (fresh, cached) in answers().into_iter().zip(answers()) {
            let want = logged(|| {
                report_as(&log_target(url), |text| scrub(text, url, *header), fresh);
            });
            let got = logged(|| prepared.report(cached));
            assert_eq!(got, want, "{url}");
        }
        assert_eq!(prepared.log_target, log_target(url).to_string());
    }
}
