// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What becomes of a batch: the lines, the verdict on each POST's answer, and the answer `deliver` gives core.
//!
//! The sink counts consumed records in the ACK prefix: delivered (2xx) and empty records. A permanent refusal is
//! never acceptance: it stops the batch, and when it is the first record the answer is REFUSED with BUSBAR-7071,
//! leaving core to decide whether to drop the set or offer it to a successor binding. After a delivered prefix
//! the ACK covers only that prefix, and core may offer the rest again under a fresh delivery id.
//! A transport error or an HTTP 408, 425, 429 or 5xx stops the batch. Core owns backoff and retry decisions
//! (IF §12.3). It increments `attempt` on a resend, keeping the ID for the whole set and assigning a fresh ID
//! to the suffix after a positive partial ACK.

use busbar_plugin_sdk::typed::export::Lines;
use busbar_plugin_sdk::typed::{fact, failed, Fail, SecureVec};

pub(crate) use crate::cold::{bad_line, refused_fail, step_fail};

/// BUSBAR-7070: the host refused the target.
pub(crate) const DISABLED: u16 = 7070;
/// BUSBAR-7071: the receiver refused a line with a status that will not pass; the batch is refused to core.
pub const NON_2XX: u16 = 7071;
/// BUSBAR-7072: a transport failure.
pub(crate) const TRANSPORT_ERROR: u16 = 7072;
/// The error numbers this plugin may raise (D_ERRORS, strictly ascending).
pub const ERRORS: &[u16] = &[DISABLED, NON_2XX, TRANSPORT_ERROR];

/// Every POST is a status-only FETCH (`step::fetch_status`, core 3.0): the host returns the status and
/// headers and closes the connection without reading the response body. The status-only request
/// sets `max_body` to 0.
pub const RESPONSE_CAP: u64 = 0;

/// A batch that cannot be read to its end, or that does not hold the `lines` lines core stated on the call
/// (export 4.0), is refused whole, before a line of it is POSTed.
pub fn check(batch: Lines<'_>, lines: u32) -> Result<(), Fail> {
    let mut found = 0u64;
    for line in batch {
        line.map_err(bad_line)?;
        found += 1;
    }
    if found != u64::from(lines) {
        return Err(crate::cold::wrong_count(lines, found));
    }
    Ok(())
}

/// The HMAC domain and its zero-byte separator (DES-347 r3 §2).
const KEY_DOMAIN: &[u8] = b"busbar.export.idempotency.v1\0";

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn write_hex_lower(bytes: &[u8], out: &mut [u8]) {
    debug_assert_eq!(out.len(), bytes.len() * 2);
    let (pairs, _) = out.as_chunks_mut::<2>();
    for (&byte, pair) in bytes.iter().zip(pairs) {
        pair[0] = HEX_LOWER[usize::from(byte >> 4)];
        pair[1] = HEX_LOWER[usize::from(byte & 0x0f)];
    }
}

pub fn hex_prefix(prefix: &[u8; 16]) -> [u8; 32] {
    let mut hex = [0; 32];
    write_hex_lower(prefix, &mut hex);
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
        write_hex_lower(&delivery.to_be_bytes(), &mut key[33..49]);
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
        .find(|(name, _)| name.eq_ignore_ascii_case(crate::config::HDR_RETRY_AFTER))?;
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
    crate::cold::upstream_fail(target, status, retry_after(headers))
}

/// A batch that stops before consuming a record answers the failure and its facts; after a partial delivery the
/// host consumes only the acknowledged count (answered), so the failure is never built.
pub fn stopped(accepted: u32, fail: impl FnOnce() -> Fail) -> Result<u64, Fail> {
    if accepted == 0 {
        Err(fail())
    } else {
        Ok(u64::from(accepted))
    }
}
