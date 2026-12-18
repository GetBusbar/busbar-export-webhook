// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire golden recorder (test code; the engine's busbar-plugin-test `golden`, which this repository does not
//! link): drives this plugin's linked image through its real entries, the crossings core makes, and records every
//! answer byte for byte, one line per crossing: `<label> <status> <hex>`. Equal transcripts are identical wire bytes.
//! NEEDs are answered by the caller (`need_res` builds one answer); each step is recorded. The host (its crypto
//! table) is the caller's: the wire golden's answers every crypto call "unsupported".

use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{ChainBufs, Instance, OpenAnswer, OutLease, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::{Kind, LinkedPlugin};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::watch::{ENTRY_DESCRIBE, ENTRY_OPEN, ENTRY_RESUME};
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::types::{Bytes, Call, Status};

/// The answer block every crossing writes into (16 MiB, the reply cap).
const MAX_OUT: usize = 16 << 20;

/// The instance slot every crossing runs as. Core runs each entry under the SDK's entry guard
/// (`entry::guard_fixed`, IF §10.7): the slot is the thread's entry owner for the call, so host `random` and
/// `crypto` serve it (outside an entry they answer RNG) and their arena is reclaimed at the entry's exit.
const SLOT: u32 = 1;

/// A method's entry index (its slot), as core's guard records it.
fn method(slot: usize) -> u8 {
    u8::try_from(slot).expect("a method slot below 56")
}

struct Recorder {
    log: String,
    block: Vec<u8>,
}

impl Recorder {
    fn new() -> Self {
        Self {
            log: String::new(),
            block: vec![0; MAX_OUT],
        }
    }

    /// One crossing, recorded as a line: `f` runs as entry `entry_index` of [`SLOT`] inside the entry guard.
    /// Returns its answer slice (valid until the next crossing).
    fn cross(
        &mut self,
        label: &str,
        entry_index: u8,
        f: impl FnOnce(&mut OutLease) -> Status,
    ) -> &[u8] {
        let (status, len) = entry::guard_fixed(SLOT, entry_index, &mut self.block, |lease| {
            let status = f(lease);
            (status, lease.with_answer(<[u8]>::len))
        })
        .expect("the entry guard ran");
        let bytes = &mut self.block[..len];
        if label == "open" || label.starts_with("open.") {
            normalize_instance(bytes);
        }
        let _ = write!(self.log, "{label} {} ", status.0);
        for b in bytes.iter() {
            let _ = write!(self.log, "{b:02x}");
        }
        self.log.push('\n');
        bytes
    }
}

/// Replace only the per-run heap address in an open answer's INSTANCE record with zeros.
fn normalize_instance(bytes: &mut [u8]) {
    let mut at = 0;
    while let Some((rec_tag, len)) = record_head(bytes, at) {
        let body = at + 8;
        if rec_tag == busbar_plugin_sdk::records::tag::INSTANCE && len == 8 {
            if let Some(inst) = bytes.get_mut(body..body + 8) {
                inst.fill(0);
            }
        }
        at = body + len.next_multiple_of(8);
    }
}

/// The record head at `at` (tag u16, reserved u16, body length u32; native-endian): its tag and body length.
fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}

/// One NEED_RES record as core's need router writes it: `op`, `status`, `a`, data0, then data1's header pairs (a
/// non-OK answer carries only its status). Every field native-endian, the record padded to 8.
pub fn need_res(op: u32, status: u32, a: u64, data0: &[u8], pairs1: &[(&str, &[u8])]) -> Vec<u8> {
    let ok = status == 0;
    let mut data1 = Vec::new();
    for (name, value) in pairs1.iter().filter(|_| ok) {
        let body = 8 + name.len() + value.len();
        data1.extend_from_slice(&tag::PAIR.to_ne_bytes());
        data1.extend_from_slice(&[0, 0]);
        data1.extend_from_slice(&(body as u32).to_ne_bytes());
        data1.extend_from_slice(&(name.len() as u32).to_ne_bytes());
        data1.extend_from_slice(&[0; 4]);
        data1.extend_from_slice(name.as_bytes());
        data1.extend_from_slice(value);
        data1.resize(data1.len().next_multiple_of(8), 0);
    }
    let (a, data0) = if ok { (a, data0) } else { (0, &[][..]) };
    let mut out = Vec::new();
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&((40 + data0.len() + data1.len()) as u32).to_ne_bytes());
    for word in [op, status] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for word in [a, 0] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for len in [data0.len(), data1.len()] {
        out.extend_from_slice(&(len as u32).to_ne_bytes());
    }
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(data0);
    out.extend_from_slice(&data1);
    out.resize(out.len().next_multiple_of(8), 0);
    out
}

/// Describe, then check and open with `settings` (each open NEED step answered with `answer(need records)`), every
/// crossing recorded: the opened instance of kind `K`, if any.
fn admit<K: Kind>(
    rec: &mut Recorder,
    host: &'static Host,
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    answer: &mut impl FnMut(&[u8]) -> Vec<u8>,
) -> Option<Instance<K>> {
    let image = Admitted::linked(plugin).expect("a linked image");
    rec.cross("describe", ENTRY_DESCRIBE, |lease| {
        image.describe(host, lease)
    });
    let _ = admit_open::<K>(rec, host, image, "check", OPEN_DRY_RUN, settings, answer);
    admit_open::<K>(rec, host, image, "open", 0, settings, answer)
}

fn admit_open<K: Kind>(
    rec: &mut Recorder,
    host: &'static Host,
    image: Admitted,
    label: &str,
    flags: u32,
    settings: &[u8],
    answer: &mut impl FnMut(&[u8]) -> Vec<u8>,
) -> Option<Instance<K>> {
    let (mut inst, mut chain) = (None, None);
    let mut need = rec.cross(label, ENTRY_OPEN, |lease| {
        match image.open::<K>(host, settings.to_vec(), flags, lease) {
            OpenAnswer::Done(status, opened) => {
                inst = opened;
                status
            }
            OpenAnswer::Chain(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for step in 1..=16 {
        let Some(c) = chain.as_mut() else { break };
        let results = answer(need);
        let mut done = false;
        need = rec.cross(&format!("{label}.{step}"), ENTRY_RESUME, |lease| {
            match c.resume(results, lease) {
                Resumed::Need => Status::NEED,
                Resumed::Done(status, opened) => {
                    done = true;
                    inst = opened;
                    status
                }
            }
        });
        if done {
            chain = None;
        }
    }
    inst
}

/// One async call over `bufs` and each NEED step after it (at most `steps`), every crossing recorded.
#[allow(clippy::too_many_arguments)]
fn chain<K: Kind>(
    rec: &mut Recorder,
    label: &str,
    inst: &Instance<K>,
    slot: usize,
    steps: usize,
    bufs: ChainBufs,
    pack: impl FnOnce(&ChainBufs, &mut dyn FnMut(&Call<'_>) -> Status) -> Status,
    answer: &mut impl FnMut(&[u8]) -> Vec<u8>,
) {
    let mut chain = None;
    let mut need = rec.cross(label, method(slot), |lease| {
        match inst.start(slot, bufs, pack, lease) {
            Started::Done(status) => status,
            Started::Need(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for step in 1..=steps {
        let Some(c) = chain.as_mut() else { break };
        let results = answer(need);
        let mut done = false;
        need = rec.cross(&format!("{label}.{step}"), ENTRY_RESUME, |lease| {
            match c.resume(results, lease) {
                Resumed::Need => Status::NEED,
                Resumed::Done(status, _) => {
                    done = true;
                    status
                }
            }
        });
        if done {
            chain = None;
        }
    }
}

/// One deliver core makes: stream, delivery id, attempt, and the batch's lines (sent as one TEXT record each, the
/// line count stated as core states it).
pub struct Deliver<'a> {
    pub stream: u32,
    pub delivery: u64,
    pub attempt: u32,
    pub lines: &'a [&'a [u8]],
}

/// An export image's transcript on `host` (its crypto, and the process's deployment id): describe; check, then open,
/// with `settings`; each of `delivers` (and its NEED steps, at most `steps` per call, answered with
/// `answer(need records)`); each `(scope, snapshot records)` of `renders`; each delivery id of `confirms`.
#[allow(clippy::too_many_arguments)]
pub fn export(
    host: &'static Host,
    steps: usize,
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    delivers: &[Deliver<'_>],
    renders: &[(u32, &[u8])],
    confirms: &[u64],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    use busbar_plugin_sdk::export as kind;
    let mut rec = Recorder::new();
    let Some(inst) = admit::<kind::Marker>(&mut rec, host, plugin, settings, &mut answer) else {
        return rec.log;
    };
    for (n, d) in delivers.iter().enumerate() {
        let mut batch = Reply::new();
        for line in d.lines {
            batch.put(tag::TEXT, line).expect("a line record");
        }
        let mut bufs = ChainBufs::new();
        let at = bufs.push(batch.as_bytes().to_vec());
        let lines = u32::try_from(d.lines.len()).expect("a line count");
        let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
            kind::pack::deliver(0, d.stream, d.delivery, d.attempt, lines, b.get(at), |c| {
                f(c)
            })
        };
        chain(
            &mut rec,
            &format!("deliver.{n}"),
            &inst,
            kind::slot::deliver,
            steps,
            bufs,
            pack,
            &mut answer,
        );
    }
    for (n, &(scope, snapshot)) in renders.iter().enumerate() {
        rec.cross(
            &format!("render.{n}"),
            method(kind::slot::render),
            |lease| {
                kind::pack::render(0, scope, Bytes::new(snapshot), |c| {
                    inst.call(kind::slot::render, c, lease)
                })
            },
        );
    }
    for (n, &delivery) in confirms.iter().enumerate() {
        let pack = |_: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
            kind::pack::confirm(0, delivery, |c| f(c))
        };
        chain(
            &mut rec,
            &format!("confirm.{n}"),
            &inst,
            kind::slot::confirm,
            steps,
            ChainBufs::new(),
            pack,
            &mut answer,
        );
    }
    rec.log
}
