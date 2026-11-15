// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// Both doors refuse unsupported scrape and serve operations with explanatory errors.

use busbar_contract::abi::export::{self, ScrapeIn, ServeIn};
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_plugin_test::{both, Answer, Called, Export, Host, Image, Loans, Opened};

const SETTINGS: &[u8] = br#"{"url":"https://w.example/in"}"#;

/// The cdylib this package builds (`--features dropped-in`), found by the safe host.
const LIB: &str = "busbar_export_webhook_plugin";

/// The door, linked or dropped in, opened on `SETTINGS`.
fn opened(host: &Host, image: &str, img: Image<Export>) -> Opened<Export> {
    host.open(img, "export.sibling", SETTINGS)
        .unwrap_or_else(|e| panic!("{image}: the door opens: {e:?}"))
}

/// The answer of a crossing that never answers SHORT.
fn answered<'o, I, O>(called: Called<'o, I, O>) -> Answer<'o, I, O> {
    match called {
        Called::Ready(a) => a,
        Called::Pending(p) => {
            p.leak_loans();
            panic!("a push sink's scrape and serve never answer SHORT");
        }
    }
}

/// The outcome and error text of `scrape` and of `serve`.
fn answers(p: &mut Opened<Export>) -> [(Outcome, Option<String>); 2] {
    let text = |e: Option<&[u8]>| e.map(|e| String::from_utf8_lossy(e).into_owned());
    let scraped = {
        let a = answered(p.call::<{ export::slot::SCRAPE }>(Loans::<ScrapeIn>::new()));
        assert_eq!(a.get(|o| o.written), 0, "a refused scrape writes nothing");
        (a.outcome(), text(a.error()))
    };
    let served = {
        let a = answered(p.call::<{ export::slot::SERVE }>(Loans::<ServeIn>::new()));
        (a.outcome(), text(a.error()))
    };
    [scraped, served]
}

#[test]
fn a_push_sink_refuses_scrape_and_serve_saying_why_through_both_doors() {
    let want = [
        (
            Outcome::Refused,
            Some(busbar_contract::abi::sdk::export::NO_EXPOSITION.to_string()),
        ),
        (
            Outcome::Refused,
            Some(busbar_contract::abi::sdk::export::NO_ROUTE.to_string()),
        ),
    ];
    both::<Export>(LIB, busbar_export_webhook::door, |image, img| {
        let host = Host::new(busbar_contract::services::test_caller_binding());
        let mut p = opened(&host, image, img);
        assert_eq!(answers(&mut p), want, "dropped in: {}", image == "cdylib");
    });
}
