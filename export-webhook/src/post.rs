// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What becomes of a batch: the lines, the verdict on each POST's answer, and the answer `deliver` gives core.
//!
//! The sink has no retry, no timer and no queue (IF §12.3): a line the receiver took is `accepted`; a line it
//! refused for good is dropped with BUSBAR-7071 (and counts toward the prefix, as 1.5.5 dropped it); a failure
//! that may pass (a transport error, 408, 425, 429, 5xx) stops the batch, and core decides whether to resend the
//! rest under the same `delivery` with `attempt` + 1.

use busbar_plugin_abi::export::{self, Ack};
use busbar_plugin_abi::fail::{fact, failed, refused, Fail};
use busbar_plugin_abi::need::need::NeedErr;
use busbar_plugin_abi::records::{tag, Records, Reply, Writer};
use busbar_plugin_abi::secure::SecureVec;

/// BUSBAR-7070: the host refused the target.
const DISABLED: u16 = 7070;
/// BUSBAR-7071: a line was dropped (the receiver answered a status that will not pass).
pub const NON_2XX: u16 = 7071;
/// BUSBAR-7072: a transport failure.
const TRANSPORT_ERROR: u16 = 7072;
/// The error numbers this plugin may raise (D_ERRORS, strictly ascending).
pub const ERRORS: &[u16] = &[DISABLED, NON_2XX, TRANSPORT_ERROR];

/// The sink reads none of a receiver's answer body: every POST is a status-only FETCH (`step::fetch_status`,
/// core 3.0), so the host discards the body as it arrives and a receiver that answers at any length is judged
/// by its status alone. A status-only FETCH states no body cap, so this is 0. (The 4 KiB cap it replaces made
/// a receiver answering more than that a transport failure, resent for ever.)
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

/// Copy the next line into wiped storage for the pending FETCH. Reuse similarly sized buffers
/// and release an outlier before waiting on a much smaller POST.
pub fn copy_line(batch: &[u8], at: usize, body: &mut SecureVec) -> Result<Option<usize>, Fail> {
    let Some((line, next)) = line_at(batch, at)? else {
        return Ok(None);
    };
    debug_assert!(body.is_empty());
    if line.len() > body.capacity() || line.len() < body.capacity() / 2 {
        *body = SecureVec::from(line);
    } else {
        body.extend_from_slice(line);
    }
    Ok(Some(next))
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

/// The HMAC domain of the `Idempotency-Key` prefix (DES-347 r3 §2).
const KEY_DOMAIN: &[u8] = b"busbar.export.idempotency.v1";

const PREFIX_BYTES: usize = 16;
pub type KeyPrefix = [u8; PREFIX_BYTES];
pub type HexPrefix = [u8; PREFIX_BYTES * 2];
const DELIVERY_START: usize = size_of::<HexPrefix>() + 1;
const LINE_START: usize = DELIVERY_START + size_of::<u64>() * 2 + 1;
const MAX_KEY_LEN: usize = LINE_START + u32::MAX.ilog10() as usize + 1;

fn lower_hex(bytes: &[u8], out: &mut [u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (&byte, pair) in bytes.iter().zip(out.chunks_exact_mut(2)) {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 0x0f)];
    }
}

pub fn hex_prefix(prefix: &KeyPrefix) -> HexPrefix {
    let mut hex = HexPrefix::default();
    lower_hex(prefix, &mut hex);
    hex
}

/// 32 hex prefix digits, a dash, 16 hex delivery digits, a dash, and up to 10 decimal line digits.
pub struct DeliveryKey([u8; MAX_KEY_LEN]);

impl DeliveryKey {
    pub fn new(prefix: &HexPrefix, delivery: u64) -> Self {
        let mut key = [0; MAX_KEY_LEN];
        key[..prefix.len()].copy_from_slice(prefix);
        key[prefix.len()] = b'-';
        lower_hex(
            &delivery.to_be_bytes(),
            &mut key[DELIVERY_START..LINE_START - 1],
        );
        key[LINE_START - 1] = b'-';
        Self(key)
    }

    pub fn line(&mut self, index: u32) -> &[u8] {
        let mut decimal = itoa::Buffer::new();
        let digits = decimal.format(index).as_bytes();
        let end = LINE_START + digits.len();
        self.0[LINE_START..end].copy_from_slice(digits);
        &self.0[..end]
    }
}

pub fn mac_prefix(digest: &[u8]) -> Option<KeyPrefix> {
    digest.first_chunk().copied()
}

/// The instance's key prefix: the first 16 bytes of `HMAC-SHA256(key = deployment id, data = KEY_DOMAIN 0x00
/// url)`, `url` being the canonical target (DES-347 r3 §2, PM amendment B: scoped per destination, no ABI
/// change). The deployment id is the HMAC key, so the header never reveals it and no receiver can join it with
/// an opted-in `deployment_id` field. `mac` returns the prefix of the host's HMAC-SHA256.
///
/// While the deployment id is unreadable (boot steps 2a/2b, `--check-config`), the answer is F_BUSY with
/// Retry-After 1 s, which charges no attempt; the sink never falls back to the bare `delivery` (§2.1).
pub fn prefix_for(
    deployment: Option<[u8; 16]>,
    mac: impl FnOnce(&[u8], &[u8]) -> Option<KeyPrefix>,
    url: &str,
) -> Result<KeyPrefix, Fail> {
    let Some(deployment) = deployment else {
        return Err(Fail::failed_because(
            failed::F_BUSY,
            "the request-log webhook waits for the deployment to be stamped",
        )
        .with_fact(fact::FACT_RETRY_AFTER_S, 1));
    };
    let mut scope = Vec::with_capacity(KEY_DOMAIN.len() + 1 + url.len());
    scope.extend_from_slice(KEY_DOMAIN);
    scope.push(0);
    scope.extend_from_slice(url.as_bytes());
    mac(&deployment, &scope).ok_or_else(|| {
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
    /// A status that will not pass on a resend: the line is dropped and warned (BUSBAR-7071).
    Dropped,
    /// A status that may pass (408, 425, 429, 5xx): the batch stops here.
    Retry,
}

/// The `Retry-After` header as delta-seconds (an HTTP-date is not read).
fn retry_after(headers: &[(String, SecureVec)]) -> Option<u64> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
        .map(|v| v.trim_matches([' ', '\t']))
        .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse().ok())
}

pub fn verdict(status: u16) -> Verdict {
    match status {
        200..=299 => Verdict::Sent,
        408 | 425 | 429 | 500..=599 => Verdict::Retry,
        _ => Verdict::Dropped,
    }
}

/// The Fail a stopped batch carries: the receiver's status and `Retry-After` as facts, never a decision.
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

/// Before the first accepted record, return the failure and its facts. After a partial delivery
/// the host consumes only the acknowledged count, so skip constructing the failure.
pub fn stopped(accepted: u32, fail: impl FnOnce() -> Fail) -> Result<Reply, Fail> {
    if accepted == 0 {
        Err(fail())
    } else {
        ack(accepted)
    }
}

/// The accepted prefix (ACCEPTED custody, including permanent drops and empty lines).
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
