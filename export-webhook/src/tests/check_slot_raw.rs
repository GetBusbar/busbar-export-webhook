// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LEFT OUT of the safe-test-host port (SDK-SAFE-TEST-HOST §6): the CHECK slot driven through the
//! door. Its `in` lends a list of `CheckInstance`s, and the boundary's `Loans` builds a list only of
//! a reviewed all-zero row; `CheckInstance` is not one yet (`test_support` `all_zero!(row: ..)`).
//! Until that row lands this test keeps its raw frame over the loader's dispatcher, moved here
//! from `tests.rs` (only the wipe probe's closure form changed) so the rest of `tests.rs` holds no
//! raw crossing.

use super::*;

/// THE CHECK SLOT THROUGH THE DOOR: the phase maps to its check, its findings are leased as JSON,
/// and an unknown phase is refused.
#[test]
fn the_check_slot_maps_its_phase_and_leases_the_findings() {
    use busbar_contract::abi::export::{
        CheckIn, CheckInstance, CheckOut, CHECK_PHASE_INSTANCES, CHECK_PHASE_LIMITS,
    };
    use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Outcome};
    use busbar_contract::abi::mechanism::lifecycle::slot;
    use busbar_contract::abi::sdk::door::{blank_in, blank_out};
    use busbar_plugin_loader::dispatch::Frame;
    crate::wipe_probe::probe(|| {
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
        let expected = super::check(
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
    })
    .assert_wiped(&["check settings JSON"]);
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
