// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What becomes of a batch: the lines, the verdict on each POST's answer, and the answer `deliver` gives core.
//!
//! The sink counts consumed records in the ACK prefix: delivered (2xx) and empty records. A permanent refusal is
//! never acceptance: it stops the batch, and when it is the first record the answer is REFUSED with BUSBAR-7071,
//! which core drops as `refused` and counts in `busbar_export_dropped_total` (after a delivered prefix the ACK
//! covers only that prefix, and core offers the rest again under a fresh delivery id).
//! A transport error or an HTTP 408, 425, 429 or 5xx stops the batch. Core owns backoff and retry decisions
//! (IF §12.3). It increments `attempt` on a resend, keeping the ID for the whole set and assigning a fresh ID
//! to the suffix after a positive partial ACK.

use busbar_plugin_abi::export::{self, Ack};
use busbar_plugin_abi::fail::{fact, failed, refused, Fail};
use busbar_plugin_abi::need::need::NeedErr;
use busbar_plugin_abi::records::{tag, Records, Reply, Writer};
use busbar_plugin_abi::secure::SecureVec;

/// BUSBAR-7070: the host refused the target.
const DISABLED: u16 = 7070;
/// BUSBAR-7071: the receiver refused a line with a status that will not pass; the batch is refused to core.
pub const NON_2XX: u16 = 7071;
/// BUSBAR-7072: a transport failure.
const TRANSPORT_ERROR: u16 = 7072;
/// The error numbers this plugin may raise (D_ERRORS, strictly ascending).
pub const ERRORS: &[u16] = &[DISABLED, NON_2XX, TRANSPORT_ERROR];

/// Every POST is a status-only FETCH (`step::fetch_status`, core 3.0): the host returns the status and
/// headers and closes the connection without reading the response body. The status-only request
/// sets `max_body` to 0.
pub const RESPONSE_CAP: u64 = 0;

/// The record at byte `at` of a delivered batch, in place: its body, which is exactly one line (a newline byte in
/// it is part of the line), and where the next record starts. `None` at the end. The host writes one generic
/// `TEXT` record per line (busbar-ports `codec::export`, ruling p3-1); a batch that holds anything else is the
/// host's defect and is refused.
pub fn line_at(batch: &[u8], at: usize) -> Result<Option<(&[u8], usize)>, Fail> {
    let mut records = Records::new(batch.get(at..).unwrap_or_default());
    match records.next_rec() {
        None => Ok(None),
        Some(Ok(record)) if record.tag == tag::TEXT => {
            Ok(Some((record.body, batch.len() - records.rest().len())))
        }
        Some(Ok(record)) => Err(Fail::refused_because(
            refused::R_INVALID,
            format!(
                "a delivered batch is one TEXT record per line; found record tag {:#06x}",
                record.tag
            ),
        )),
        Some(Err(_)) => Err(Fail::refused_because(
            refused::R_INVALID,
            "a delivered batch is one TEXT record per line; its records do not frame",
        )),
    }
}

/// A batch that cannot be read to its end, or that does not hold the `lines` lines core stated on the call
/// (export 4.0), is refused whole, before a line of it is POSTed.
pub fn check(batch: &[u8], lines: u32) -> Result<(), Fail> {
    let (mut at, mut found) = (0, 0u64);
    while let Some((_, next)) = line_at(batch, at)? {
        at = next;
        found += 1;
    }
    if found != u64::from(lines) {
        return Err(Fail::refused_because(
            refused::R_INVALID,
            format!("core stated {lines} lines for a delivered batch that holds {found}"),
        ));
    }
    Ok(())
}

/// The HMAC domain and its zero-byte separator (DES-347 r3 §2).
const KEY_DOMAIN: &[u8] = b"busbar.export.idempotency.v1\0";

fn lower_hex(bytes: &[u8], out: &mut [u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (&byte, pair) in bytes.iter().zip(out.chunks_exact_mut(2)) {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 0x0f)];
    }
}

pub fn hex_prefix(prefix: &[u8; 16]) -> [u8; 32] {
    let mut hex = [0; 32];
    lower_hex(prefix, &mut hex);
    hex
}

/// The `Idempotency-Key` of every line of delivery `delivery`: 32 hex prefix digits, a dash, 16 hex delivery
/// digits, a dash, and up to 10 decimal line digits. `(delivery, i)` stays stable on a whole-set resend. The
/// prefix scopes it to one deployment and one destination. The line index is encoded in place.
pub struct DeliveryKey([u8; 60]);

impl DeliveryKey {
    pub fn new(prefix: &[u8; 32], delivery: u64) -> Self {
        let mut key = [0; 60];
        key[..32].copy_from_slice(prefix);
        key[32] = b'-';
        lower_hex(&delivery.to_be_bytes(), &mut key[33..49]);
        key[49] = b'-';
        Self(key)
    }

    pub fn line(&mut self, index: u32) -> &[u8] {
        let mut decimal = itoa::Buffer::new();
        let digits = decimal.format(index).as_bytes();
        let end = 50 + digits.len();
        self.0[50..end].copy_from_slice(digits);
        &self.0[..end]
    }
}

/// Derive the instance's key prefix over the domain, zero byte and canonical FETCH destination (DES-347 r3 §2,
/// PM amendment B). `mac_prefix` returns the first 16 bytes of the host's HMAC-SHA256 over those borrowed parts.
///
/// While the deployment id is unreadable (boot steps 2a/2b, `--check-config`), the answer is F_BUSY with
/// Retry-After 1 s (§2.1).
pub fn prefix_for(
    deployment: Option<[u8; 16]>,
    mac_prefix: impl FnOnce(&[u8], &[&[u8]]) -> Option<[u8; 16]>,
    url: &str,
) -> Result<[u8; 16], Fail> {
    let Some(deployment) = deployment else {
        return Err(Fail::failed_because(
            failed::F_BUSY,
            "the request-log webhook waits for the deployment to be stamped",
        )
        .with_fact(fact::FACT_RETRY_AFTER_S, 1));
    };
    mac_prefix(&deployment, &[KEY_DOMAIN, url.as_bytes()]).ok_or_else(|| {
        Fail::failed_because(
            failed::F_INTERNAL,
            "the request-log webhook could not derive its delivery key",
        )
    })
}

/// What the receiver's answer means for one line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// 2xx: the receiver took it.
    Sent,
    /// A status that will not pass on a resend: the batch stops and is refused to core (BUSBAR-7071).
    Refused,
    /// A retryable status (408, 425, 429, 5xx) stops the batch.
    Retry,
}

/// The `Retry-After` header as delta-seconds: ASCII digits with optional surrounding HTTP whitespace.
fn retry_after(headers: &[(String, SecureVec)]) -> Option<u64> {
    let (_, value) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))?;
    let value = std::str::from_utf8(value).ok()?.trim_matches([' ', '\t']);
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub fn verdict(status: u16) -> Verdict {
    match status {
        200..=299 => Verdict::Sent,
        408 | 425 | 429 | 500..=599 => Verdict::Retry,
        _ => Verdict::Refused,
    }
}

/// A stopped batch's failure carries the receiver's status and any delta-seconds for core's retry policy. It is
/// built only when core will read it (see `stopped`).
pub fn upstream_fail(target: &str, status: u16, headers: &[(String, SecureVec)]) -> Fail {
    let fail = Fail::failed_because(
        failed::F_UPSTREAM,
        format!("request-log webhook {target} answered status {status}"),
    )
    .with_fact(fact::FACT_BACKEND_STATUS, u64::from(status));
    match retry_after(headers) {
        Some(s) => fail.with_fact(fact::FACT_RETRY_AFTER_S, s),
        None => fail,
    }
}

/// A permanent refusal from the receiver, reported to core as REFUSED (export contract: core drops the lines as
/// `refused` and counts them in `busbar_export_dropped_total`; it never retries a REFUSED answer). A REFUSED
/// Fail carries no facts, so the status rides in the text. Built only when core will read it (see `stopped`).
pub fn refused_fail(target: &str, status: u16) -> Fail {
    Fail::refused_because(
        refused::R_DENIED,
        format!("request-log webhook {target} refused the batch with status {status}"),
    )
    .with_error(NON_2XX)
}

/// The Fail a failed step carries. The text names the target only as the log lines do (masked).
pub fn step_fail(target: &str, e: NeedErr) -> Fail {
    match e {
        NeedErr::Denied => Fail::refused_because(
            refused::R_DENIED,
            format!("the host refused the webhook target {target}; fix settings.url"),
        )
        .with_error(DISABLED),
        NeedErr::Timeout => Fail::failed_because(
            failed::F_TIMEOUT,
            format!("request-log webhook {target} did not answer in time"),
        )
        .with_error(TRANSPORT_ERROR),
        NeedErr::Unavailable | NeedErr::Closed | NeedErr::Tls => Fail::failed_because(
            failed::F_UNAVAILABLE,
            format!("request-log webhook {target} could not be reached"),
        )
        .with_error(TRANSPORT_ERROR),
        NeedErr::Limit => Fail::failed_because(
            failed::F_LIMIT,
            format!("request-log webhook {target} hit a size or quota limit"),
        )
        .with_error(TRANSPORT_ERROR),
        NeedErr::Absent | NeedErr::Taken | NeedErr::Skipped | NeedErr::Invalid => {
            Fail::failed_because(
                failed::F_INTERNAL,
                format!("request-log webhook {target}: the host could not run the request"),
            )
        }
    }
}

/// A batch that stops before consuming a record answers the failure and its facts; after a partial delivery the
/// host consumes only the acknowledged count, so the failure is never built.
pub fn stopped(accepted: u32, fail: impl FnOnce() -> Fail) -> Result<Reply, Fail> {
    if accepted == 0 {
        Err(fail())
    } else {
        ack(accepted)
    }
}

/// `ACK{accepted}` carries the count of consumed records: delivered and empty ones, never a refused one.
pub fn ack(accepted: u32) -> Result<Reply, Fail> {
    let mut reply = Reply::with_capacity(16);
    reply.put_pod(
        export::tag::ACK,
        &Ack {
            accepted: u64::from(accepted),
        },
    )?;
    Ok(reply)
}
