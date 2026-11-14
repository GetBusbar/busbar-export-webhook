// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`Cuts::scrub`], the scrub from the cuts worked out once, is [`scrub`]: the same text for every
//! target, auth header and failure text, including parts that repeat, hold `*` (a cut inserts
//! `***`, so such a part can match text a cut made) or sit apart in the SDK's order.

use super::*;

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

/// Targets and auth header values whose parts repeat, hold `*`, need percent-decoding or serde
/// quoting, or are empty.
const TARGETS: &[(&str, Option<&str>)] = &[
    ("https://a.example/", None),
    ("https://siem.example.com/ingest/v1?token=abc123", None),
    (
        "https://user:pa%40ss@siem.example.com/hook/path",
        Some("Bearer s3cr3t-token-value"),
    ),
    ("https://*:*@h.example/*?*", Some("*")),
    ("https://ab:ab@h.example/ab?ab", Some("Basic ab")),
    (
        "https://a%2A:%2A@h.example/%2A%2a?q=%22x%5C",
        Some("Bearer \"q\\x"),
    ),
    ("https://u:p@h.example/***", Some("***")),
    (
        "https://x\u{e9}:\u{1f600}@h.example/\u{e9}",
        Some("  basic   \u{e9}\u{e9} "),
    ),
    ("https://h.example:8443/a/b/c?d=e&f=g", Some("")),
    ("not a url", Some("Bearer ")),
    ("https:svc:pa/ss@siem/x", None),
    ("https://ab:cd@h.example/x?ab", Some("Bearer cd")),
    ("https://a*:b*@h.example/x?a*", Some("Bearer b*")),
];

#[test]
fn the_scrub_from_the_cuts_worked_out_once_is_the_scrub() {
    let mut rng = Lcg(42);
    for (url, header) in TARGETS {
        let cuts = Cuts::new(url, *header);
        let mut pieces: Vec<String> = Cuts::new(url, *header)
            .0
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect();
        pieces.extend(
            [
                "*", "**", "***", "\"", "\\", " ", "error: ", "Basic ", "@", "%", "\u{e9}", "",
            ]
            .map(str::to_owned),
        );
        let mut texts: Vec<String> = pieces.clone();
        for _ in 0..3000 {
            let mut text = String::new();
            for _ in 0..rng.below(6) {
                let piece = &pieces[rng.below(pieces.len())];
                // A whole piece, or a cut of it (on a char boundary), so near-misses occur too.
                let cut = rng.below(piece.len() + 1);
                let cut = (0..=cut)
                    .rev()
                    .find(|i| piece.is_char_boundary(*i))
                    .unwrap_or(0);
                text.push_str(if rng.below(2) == 0 {
                    piece
                } else {
                    &piece[..cut]
                });
            }
            texts.push(text);
        }
        for text in &texts {
            assert_eq!(
                cuts.scrub(text),
                scrub(text, url, *header),
                "{url} / {header:?} / {text:?}"
            );
        }
    }
}
