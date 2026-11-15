// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The test build's wipe probe: a process-wide registry of watched payloads, each observed as it
//! is deallocated, on whichever thread frees it, by the SDK boundary's one test allocator
//! ([`Watch`], SDK-SAFE-TEST-HOST §3.4; AGREED Q24: no allocator probe of our own, no `unsafe`).
//!
//! The registry is process-wide because a payload need not die on the test thread: the loader runs
//! an export CHECK on a permanent FFI worker thread (core 3fc313e063), so `instances` registers and
//! drops its settings there.
//!
//! - One probe at a time. A [`probe`] on another thread waits until the active probe is finished;
//!   a second probe on the thread that already holds one panics instead of deadlocking.
//! - While a probe is active, a registration is recorded only from the probing test's own thread or
//!   from a core FFI worker thread (named `busbar-plugin-ffi`); every other registration, and every
//!   registration while no probe is active, is ignored.
//! - How each payload is observed: [`Watch`] reads one named block as it is freed ([`Watch::block`]),
//!   by its exact address, on any thread, and only its registered prefix (never its spare
//!   capacity). The probe runs its body once to learn the payloads it registers, then once more
//!   per payload, naming that payload's block on that run: every payload is observed, each on a
//!   run of its own. The body must register the same payloads, in the same order, on every run
//!   (the probe checks the labels).
//! - What a report proves: every recorded payload was registered by the probing test's thread or
//!   by an FFI worker during the probe window, and (for [`Report::assert_wiped`]) was freed, and
//!   found zeroed, before its run ended. Under nextest (one process per test) no other test runs in
//!   the process, so every recorded payload is the probing test's. Under plain `cargo test`, other
//!   tests' own threads cannot add records. Another test's FFI worker registrations could, so every
//!   test that drives the loader (whose open, close and CHECK run on FFI workers) either is a probe
//!   or holds the turn through [`exclusive`]: no probe window overlaps it.

use std::cell::Cell;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::ThreadId;

use busbar_plugin_test::{Block, Watch};

#[global_allocator]
static ALLOCATOR: Watch = Watch::new();

#[derive(Debug, PartialEq, Eq)]
enum Observation {
    Wiped,
    Unwiped,
}

#[derive(Debug)]
struct Record {
    label: &'static str,
    freed: bool,
    observation: Option<Observation>,
}

struct State {
    /// The probing test's thread while a probe runs its body; `None` outside every probe window.
    owner: Option<ThreadId>,
    /// This run's registrations' labels, in order.
    registered: Vec<&'static str>,
    /// The registration whose block this run observes.
    observe: Option<usize>,
}

/// The process-wide registry. The allocator never takes it (the [`Watch`] row has no user hook),
/// so a plain lock serves.
static REGISTRY: Mutex<State> = Mutex::new(State {
    owner: None,
    registered: Vec::new(),
    observe: None,
});

/// The probe turn: a running probe holds this guard until it is finished.
static TURN: Mutex<()> = Mutex::new(());

fn registry() -> MutexGuard<'static, State> {
    REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    /// Bytes the delivery line walk (`next_line`) inspected on this thread.
    static SCANNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Adds `bytes` to this thread's line-walk count.
pub(super) fn scanned(bytes: usize) {
    SCANNED.with(|n| n.set(n.get() + bytes));
}

/// This thread's line-walk count, reset to zero.
pub(super) fn take_scanned() -> usize {
    SCANNED.with(|n| n.replace(0))
}

thread_local! {
    /// This thread holds the probe turn.
    static PROBING: Cell<bool> = const { Cell::new(false) };
}

/// The core's permanent plugin FFI worker threads (core 3fc313e063, `ffi_thread`), which run an
/// export CHECK for the test that called it.
const FFI_WORKER: &str = "busbar-plugin-ffi";

/// Register only an initialized Vec/String/OsString byte payload, at its allocation's start. It is
/// recorded only while a probe is active, and only from the probing test's thread or a core FFI
/// worker thread.
pub(super) fn watch(label: &'static str, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let thread = std::thread::current();
    let worker = thread.name() == Some(FFI_WORKER);
    let mut state = registry();
    if state
        .owner
        .is_none_or(|owner| owner != thread.id() && !worker)
    {
        return;
    }
    let index = state.registered.len();
    state.registered.push(label);
    if state.observe == Some(index) {
        ALLOCATOR.block(bytes.as_ptr(), bytes.len());
    }
}

/// Register every string and map key of `value`, each as [`watch`] registers a payload.
pub(super) fn watch_value(label: &'static str, value: &serde_json::Value) {
    match value {
        serde_json::Value::String(text) => watch(label, text.as_bytes()),
        serde_json::Value::Array(values) => {
            for value in values {
                watch_value(label, value);
            }
        }
        serde_json::Value::Object(values) => {
            for (key, value) in values {
                watch(label, key.as_bytes());
                watch_value(label, value);
            }
        }
        _ => {}
    }
}

/// Holds the probe turn without probing, for a test that drives the loader (whose FFI workers
/// register payloads) but takes no probe itself: no probe window can overlap it. Its thread must
/// not start a probe while holding it.
pub(super) fn exclusive() -> MutexGuard<'static, ()> {
    assert!(
        !PROBING.with(Cell::get),
        "a probing thread already holds the turn"
    );
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Clears the probe window and the turn's thread flag when a probe ends, even by a panic.
struct Window;

impl Drop for Window {
    fn drop(&mut self) {
        let mut state = registry();
        state.owner = None;
        state.observe = None;
        state.registered.clear();
        drop(state);
        let _ = PROBING.try_with(|probing| probing.set(false));
    }
}

/// One run of `body` in the probe window, naming the block of registration `observe`: what it
/// registered, and what the named block held as it was freed (`None`: not freed in the run).
fn run(observe: Option<usize>, body: &impl Fn()) -> (Vec<&'static str>, Option<Block>) {
    {
        let mut state = registry();
        state.registered.clear();
        state.observe = observe;
        state.owner = Some(std::thread::current().id());
    }
    let freed = ALLOCATOR.armed_here(b"", body);
    let mut state = registry();
    state.owner = None;
    state.observe = None;
    (std::mem::take(&mut state.registered), freed.block)
}

/// Runs `body` in a probe window and reports every payload it registered, each observed as it
/// was freed (see the module docs).
pub(super) fn probe(body: impl Fn()) -> Report {
    assert!(!PROBING.with(Cell::get), "one probe per test thread");
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    {
        let state = registry();
        assert!(state.owner.is_none(), "one probe at a time");
    }
    PROBING.with(|probing| probing.set(true));
    let _window = Window;
    let (first, _) = run(None, &body);
    let mut records = Vec::with_capacity(first.len());
    for (index, &label) in first.iter().enumerate() {
        let (again, block) = run(Some(index), &body);
        assert_eq!(
            again.get(index).copied(),
            Some(label),
            "the probed body registers the same payloads on every run: {first:?}, then {again:?}"
        );
        records.push(Record {
            label,
            freed: block.is_some(),
            observation: block.map(|b| {
                if b.nonzero {
                    Observation::Unwiped
                } else {
                    Observation::Wiped
                }
            }),
        });
    }
    Report(records)
}

pub(super) struct Report(Vec<Record>);

impl Report {
    pub(super) fn assert_wiped(&self, labels: &[&str]) {
        for label in labels {
            assert!(
                self.0.iter().any(|record| record.label == *label),
                "no initialized payload was registered for {label}: {:?}",
                self.0
            );
        }
        assert!(!self.0.is_empty(), "the probe must observe a payload");
        for record in &self.0 {
            assert!(
                record.freed,
                "payload destruction was not observed: {record:?}"
            );
            assert_eq!(
                record.observation,
                Some(Observation::Wiped),
                "complete observation must find a wiped payload: {record:?}"
            );
        }
    }

    pub(super) fn allocations(&self) -> usize {
        self.0.len()
    }

    pub(super) fn allocations_for(&self, label: &str) -> usize {
        self.0.iter().filter(|record| record.label == label).count()
    }
}

#[test]
fn an_unwiped_payload_is_detected_without_reading_its_spare_capacity() {
    let report = probe(|| {
        let mut payload = Vec::with_capacity(16_384);
        payload.resize(8193, 0);
        payload[8192] = b'!';
        watch("control", &payload);

        drop(Vec::<u8>::with_capacity(8192));
        drop(payload);
    });
    assert_eq!(report.allocations(), 1);
    assert_eq!(report.allocations_for("control"), 1);
    assert!(report.0[0].freed, "the negative control was actually freed");
    assert_eq!(
        report.0[0].observation,
        Some(Observation::Unwiped),
        "a complete read must detect the nonzero byte in the final chunk"
    );
}

#[test]
fn a_held_payload_has_a_matched_free_and_is_wiped_on_linux() {
    let report = probe(|| {
        let mut payload = Vec::with_capacity(16_384);
        payload.resize(8193, b'!');
        watch("held control", &payload);
        drop(busbar_contract::abi::sdk::cred::Held::new(payload));
    });
    assert_eq!(report.allocations(), 1);
    assert_eq!(report.allocations_for("held control"), 1);
    report.assert_wiped(&["held control"]);
}

#[test]
fn a_live_payload_has_no_deallocation_receipt() {
    let kept = std::cell::RefCell::new(Vec::new());
    let report = probe(|| {
        let payload = b"still owned".to_vec();
        watch("live", &payload);
        kept.borrow_mut().push(payload);
    });
    assert_eq!(report.allocations(), 1);
    assert!(
        !report.0[0].freed,
        "registration is not a destruction receipt"
    );
    drop(kept);
}
