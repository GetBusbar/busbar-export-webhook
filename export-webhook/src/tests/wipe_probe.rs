// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The test build's wipe probe: a process-wide registry of watched payloads, each observed by the
//! global allocator below when it is deallocated, on whichever thread frees it.
//!
//! The registry is process-wide because a payload need not die on the test thread: the loader runs
//! an export CHECK on a permanent FFI worker thread (core 3fc313e063), so `instances` registers and
//! drops its settings there.
//!
//! - One probe at a time. A [`Probe::start`] on another thread waits until the active probe is
//!   finished or dropped; a second start on the thread that already holds a probe panics instead
//!   of deadlocking.
//! - While a probe is active, a registration is recorded only from the probing test's own thread or
//!   from a core FFI worker thread (named `busbar-plugin-ffi`); every other registration, and every
//!   registration while no probe is active, is ignored. A free from any thread is matched to a
//!   recorded payload by its exact address and observed.
//! - What a report proves: every recorded payload was registered by the probing test's thread or
//!   by an FFI worker during the probe window, and (for `assert_wiped_on_linux`) was freed, and on
//!   Linux found zeroed, before `finish`. Under nextest (one process per test) no other test runs
//!   in the process, so every recorded payload is the probing test's. Under plain `cargo test`,
//!   other tests' own threads cannot add records. Another test's FFI worker registrations could,
//!   so every test that drives the loader (whose open, close and CHECK run on FFI workers) either
//!   is a probe or holds the turn through [`exclusive`]: no probe window overlaps it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, UnsafeCell};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::ThreadId;
#[cfg(target_os = "linux")]
use std::{fs::File, os::unix::fs::FileExt, sync::OnceLock};

#[cfg(target_os = "linux")]
static MEMORY: OnceLock<File> = OnceLock::new();

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum Observation {
    Wiped,
    Unwiped,
    Bounds,
    MissingReader,
    ShortRead,
    ReadError,
}

#[derive(Debug)]
struct Record {
    label: &'static str,
    address: usize,
    len: usize,
    freed: bool,
    #[cfg(target_os = "linux")]
    observation: Option<Observation>,
}

struct State {
    /// The probing test's thread while a probe is active; `None` outside every probe window.
    owner: Option<ThreadId>,
    records: Vec<Record>,
}

/// An observation's memory read reentered the allocator, on whichever thread observed. It is set
/// only by a thread that holds the registry lock (observations run under it) and is reset and read
/// under the lock, so Relaxed suffices: the lock orders it.
#[cfg(target_os = "linux")]
static REENTERED: AtomicBool = AtomicBool::new(false);

/// The process-wide registry: [`State`] behind a spin lock, which (unlike a `std::sync::Mutex`,
/// lazily boxed on some platforms) never allocates, never parks the thread and never poisons.
struct Registry {
    locked: AtomicBool,
    state: UnsafeCell<State>,
}

// SAFETY: `state` is reached only through `Registry::lock`, whose `Locked` guard is the single
// holder of `locked` (acquired by a compare-exchange from false to true, released by its Drop), so
// at most one thread has the `&mut State` at a time. The Acquire exchange pairs with the Release
// store of the previous holder, so every write made under the lock is visible to the next holder.
// `State` is Send (a bool and a Vec of records holding only a `&'static str`, integers and flags),
// so handing it from thread to thread under the lock is sound.
unsafe impl Sync for Registry {}

static REGISTRY: Registry = Registry {
    locked: AtomicBool::new(false),
    state: UnsafeCell::new(State {
        owner: None,
        records: Vec::new(),
    }),
};

/// The probe turn: a started probe holds this guard until it is finished or dropped. It is taken
/// only in [`Probe::start`], never by the allocator, so its allocation and parking are harmless.
static TURN: Mutex<()> = Mutex::new(());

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
    /// This thread is inside the registry (holding, or about to take, its lock).
    static INSIDE: Cell<bool> = const { Cell::new(false) };
    /// This thread holds the probe turn.
    static PROBING: Cell<bool> = const { Cell::new(false) };
    /// This thread is reading a payload's bytes for an observation.
    #[cfg(target_os = "linux")]
    static READING: Cell<bool> = const { Cell::new(false) };
}

/// The reentrancy guard: while a thread holds one, the allocator hooks on that thread never touch
/// the registry, so nothing the thread allocates or frees under the lock can try to take it again.
struct Inside(());

impl Inside {
    /// `None` when this thread is already inside the registry, or its thread-locals are gone.
    fn enter() -> Option<Self> {
        INSIDE
            .try_with(|inside| (!inside.replace(true)).then_some(Inside(())))
            .ok()
            .flatten()
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        let _ = INSIDE.try_with(|inside| inside.set(false));
    }
}

/// Exclusive access to the registry's [`State`]; it borrows the [`Inside`] guard, so the lock is
/// always released before this thread's hooks may enter the registry again.
struct Locked<'a> {
    registry: &'a Registry,
    _inside: &'a Inside,
}

impl Registry {
    fn lock<'a>(&'a self, inside: &'a Inside) -> Locked<'a> {
        let mut spins = 0_u32;
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if spins < 64 {
                spins += 1;
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
        Locked {
            registry: self,
            _inside: inside,
        }
    }
}

impl Deref for Locked<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        // SAFETY: this guard holds the registry lock (see `unsafe impl Sync for Registry`).
        unsafe { &*self.registry.state.get() }
    }
}

impl DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut State {
        // SAFETY: this guard holds the registry lock, and `&mut self` makes this borrow unique.
        unsafe { &mut *self.registry.state.get() }
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        self.registry.locked.store(false, Ordering::Release);
    }
}

struct Observing;

/// Flags an allocator call made by this thread's own observation read.
#[cfg(target_os = "linux")]
fn note_reading_reentry() {
    if READING.try_with(Cell::get).unwrap_or(false) {
        REENTERED.store(true, Ordering::Relaxed);
    }
}

// SAFETY: every allocation, zeroed allocation and physical free is System's, unchanged; `realloc`
// is GlobalAlloc's default (alloc, copy, dealloc through these hooks), so a reallocated payload's
// old buffer is observed like any other free. The hooks add bookkeeping only to `dealloc`:
//
// - Thread safety: the registry is one process-wide `State` behind `Registry`'s spin lock, taken
//   with Acquire and released with Release, so a record written by one thread (a registration on
//   a test thread, a free on an FFI worker) is seen whole by the next thread that takes the lock.
// - No allocation in the allocation path: the hooks use only an atomic spin lock (spin_loop hint,
//   then the sched_yield syscall), const-initialised thread-local Cells without destructors (native
//   TLS on Linux and macOS: no lazy registration, no allocation), a scan of the existing records
//   (marking one freed allocates nothing) and, on Linux, a pread of /proc/self/mem into stack
//   storage through the descriptor opened in `Probe::start`. If that read ever allocated, the hook
//   on that thread would see READING, set REENTERED, and `Probe::finish` would fail.
// - Reentrancy: a thread holds an `Inside` guard for as long as it holds the lock (`Locked`
//   borrows it). `watch` can grow the records Vec under the lock; that allocation reaches `alloc`,
//   which never touches the registry, and the old buffer's free reaches `dealloc`, which sees
//   INSIDE on this thread and goes straight to System. So no hook ever spins on a lock its own
//   thread holds. If this thread's TLS is already gone, the hook also skips the registry: a missed
//   free can only fail a report (a record stays unfreed), never make one pass.
// - No deadlock across threads: a lock holder only runs registry code and System calls; a thread
//   spinning in `dealloc` holds nothing (it has not reached System yet), so the holder always
//   finishes and releases. A forked child never needs a lock another thread held at fork time:
//   std's Command neither allocates nor frees between fork and exec.
// - Lock poisoning: a spin lock has no poison state. The only panics under it are a records Vec
//   capacity overflow in `watch` (an allocation failure aborts instead); `Locked`'s Drop releases
//   the lock during unwinding, and every mutation is a single step, so the state stays consistent.
//   The probe turn (a std Mutex) is taken outside the allocator, and its poison is recovered,
//   because `Probe::start` resets the registry.
// - Ordering against finish: an observation completes, and the lock is released, before the
//   source allocation reaches System, so a record is marked freed before its memory can be reused.
//   A payload freed on another thread is in the report when that free happens before
//   `Probe::finish` takes the lock: the FFI worker completes the CHECK call, drops included,
//   before it signals the waiting test thread, and the lock carries the record across.
// - Concurrent tests: they share one `State` only through the lock, so they cannot corrupt it.
//   `TURN` keeps two probes from ever being active at once, `start` clears the records and
//   `finish` takes them, and a registration outside any probe window, or from a thread that is
//   neither the probe's owner nor an FFI worker, is dropped.
// - What is read: the source allocation is never dereferenced through Rust in dealloc; Linux copies
//   its registered byte prefix through the preopened /proc/self/mem descriptor into initialized
//   stack storage before System frees it. Reading even a previously initialized prefix as a Rust
//   slice at dealloc is not justified. No allocation capacity, unrelated allocation, object
//   padding or physically freed memory is read.
unsafe impl GlobalAlloc for Observing {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        #[cfg(target_os = "linux")]
        note_reading_reentry();
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        #[cfg(target_os = "linux")]
        note_reading_reentry();
        if let Some(inside) = Inside::enter() {
            let mut state = REGISTRY.lock(&inside);
            if state.owner.is_some() {
                if let Some(record) = state
                    .records
                    .iter_mut()
                    .find(|record| !record.freed && record.address == ptr as usize)
                {
                    record.freed = true;
                    #[cfg(target_os = "linux")]
                    {
                        let observation = READING
                            .try_with(|reading| {
                                reading.set(true);
                                let observation =
                                    observe(record.address, record.len, layout.size());
                                reading.set(false);
                                observation
                            })
                            .unwrap_or(Observation::ReadError);
                        record.observation = Some(observation);
                    }
                }
            }
            drop(state);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Observing = Observing;

#[cfg(target_os = "linux")]
fn observe(address: usize, len: usize, allocation_size: usize) -> Observation {
    if len > allocation_size || address.checked_add(len).is_none() {
        return Observation::Bounds;
    }
    let Some(memory) = MEMORY.get() else {
        return Observation::MissingReader;
    };
    let Ok(address) = u64::try_from(address) else {
        return Observation::Bounds;
    };
    let mut chunk = [0_u8; 4096];
    let mut offset = 0;
    let mut wiped = true;
    while offset < len {
        let count = chunk.len().min(len - offset);
        let Some(at) = address.checked_add(offset as u64) else {
            return Observation::Bounds;
        };
        match memory.read_at(&mut chunk[..count], at) {
            Ok(read) if read == count => {
                wiped &= chunk[..count].iter().all(|byte| *byte == 0);
                offset += count;
            }
            Ok(_) => return Observation::ShortRead,
            Err(_) => return Observation::ReadError,
        }
    }
    if wiped {
        Observation::Wiped
    } else {
        Observation::Unwiped
    }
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
    let inside = Inside::enter().expect("a payload is registered outside the wipe-probe registry");
    let mut state = REGISTRY.lock(&inside);
    if state
        .owner
        .is_none_or(|owner| owner != thread.id() && !worker)
    {
        return;
    }
    let address = bytes.as_ptr() as usize;
    if let Some(record) = state
        .records
        .iter_mut()
        .find(|record| !record.freed && record.address == address)
    {
        record.len = record.len.max(bytes.len());
    } else {
        state.records.push(Record {
            label,
            address,
            len: bytes.len(),
            freed: false,
            #[cfg(target_os = "linux")]
            observation: None,
        });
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

/// The active probe: it holds the process-wide probe turn until it is finished or dropped.
pub(super) struct Probe {
    _turn: MutexGuard<'static, ()>,
}

impl Probe {
    pub(super) fn start() -> Self {
        #[cfg(target_os = "linux")]
        MEMORY
            .get_or_init(|| File::open("/proc/self/mem").expect("open the Linux memory observer"));
        assert!(!PROBING.with(Cell::get), "one probe per test thread");
        let owner = std::thread::current().id();
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let inside = Inside::enter().expect("a probe starts outside the wipe-probe registry");
        let mut state = REGISTRY.lock(&inside);
        let overlapped = state.owner.is_some();
        state.records.clear();
        #[cfg(target_os = "linux")]
        REENTERED.store(false, Ordering::Relaxed);
        state.owner = Some(owner);
        drop(state);
        drop(inside);
        let probe = Self { _turn: turn };
        PROBING.with(|probing| probing.set(true));
        assert!(!overlapped, "one probe at a time");
        probe
    }

    pub(super) fn finish(self) -> Report {
        let inside = Inside::enter().expect("a probe finishes outside the wipe-probe registry");
        let mut state = REGISTRY.lock(&inside);
        state.owner = None;
        let records = std::mem::take(&mut state.records);
        #[cfg(target_os = "linux")]
        let reentered = REENTERED.swap(false, Ordering::Relaxed);
        drop(state);
        drop(inside);
        #[cfg(target_os = "linux")]
        assert!(!reentered, "the memory read reentered the allocator");
        Report(records)
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        if let Some(inside) = Inside::enter() {
            let mut state = REGISTRY.lock(&inside);
            state.owner = None;
            state.records.clear();
        }
        let _ = PROBING.try_with(|probing| probing.set(false));
    }
}

pub(super) struct Report(Vec<Record>);

impl Report {
    pub(super) fn assert_wiped_on_linux(&self, labels: &[&str]) {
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
            #[cfg(target_os = "linux")]
            assert_eq!(
                record.observation,
                Some(Observation::Wiped),
                "complete OS observation must find a wiped payload: {record:?}"
            );
        }
        #[cfg(not(target_os = "linux"))]
        eprintln!("memory-proof gap: this platform checks behavior and matched frees only; byte wiping requires the Linux /proc/self/mem observer");
    }

    pub(super) fn allocations(&self) -> usize {
        self.0.len()
    }

    pub(super) fn allocations_for(&self, label: &str) -> usize {
        self.0.iter().filter(|record| record.label == label).count()
    }
}

#[test]
#[cfg(target_os = "linux")]
fn an_unwiped_payload_is_detected_without_reading_its_spare_capacity() {
    let probe = Probe::start();
    let mut payload = Vec::with_capacity(16_384);
    payload.resize(8193, 0);
    payload[8192] = b'!';
    watch("control", &payload);

    drop(Vec::<u8>::with_capacity(8192));
    drop(payload);
    let report = probe.finish();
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
    let probe = Probe::start();
    let mut payload = Vec::with_capacity(16_384);
    payload.resize(8193, b'!');
    watch("held control", &payload);
    drop(busbar_contract::abi::sdk::cred::Held::new(payload));
    let report = probe.finish();
    assert_eq!(report.allocations(), 1);
    assert_eq!(report.allocations_for("held control"), 1);
    report.assert_wiped_on_linux(&["held control"]);
}

#[test]
fn a_live_payload_has_no_deallocation_receipt() {
    let probe = Probe::start();
    let payload = b"still owned".to_vec();
    watch("live", &payload);
    let report = probe.finish();
    assert_eq!(report.allocations(), 1);
    assert!(
        !report.0[0].freed,
        "registration is not a destruction receipt"
    );
    drop(payload);
}
