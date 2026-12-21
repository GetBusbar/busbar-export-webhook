// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Batch validation, idempotency key derivation, and HTTP response classification.

use busbar_plugin_sdk::typed::export::Lines;
use busbar_plugin_sdk::typed::{fact, failed, Fail, SecureVec};

pub(crate) use crate::cold::{bad_line, refused_fail, step_fail};

pub(crate) const DISABLED: u16 = 7070;
pub const NON_2XX: u16 = 7071;
pub(crate) const TRANSPORT_ERROR: u16 = 7072;
/// Declared diagnostic error numbers in strictly ascending order.
pub const ERRORS: &[u16] = &[DISABLED, NON_2XX, TRANSPORT_ERROR];

/// Status-only FETCH (`max_body = 0`): host returns response head without reading the body.
pub const RESPONSE_CAP: u64 = 0;

/// Refuses the entire batch before posting if framing is invalid or line count mismatches.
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

/// In-place buffer for `<32-hex-prefix>-<16-hex-delivery>-<decimal-line>` (max 60 bytes).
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

/// Derives the 16-byte destination-scoped prefix via host HMAC-SHA256; returns `F_BUSY` with
/// `Retry-After: 1` while the deployment ID is unstamped.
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Sent,
    Refused,
    Retry,
}

/// Parses `Retry-After` delta-seconds (ASCII digits with optional HTTP OWS).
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

pub fn upstream_fail(target: &str, status: u16, headers: &[(String, SecureVec)]) -> Fail {
    crate::cold::upstream_fail(target, status, retry_after(headers))
}

/// Returns the partial ACK count if any records were consumed; builds `fail` only when `accepted == 0`.
pub fn stopped(accepted: u32, fail: impl FnOnce() -> Fail) -> Result<u64, Fail> {
    if accepted == 0 {
        Err(fail())
    } else {
        Ok(u64::from(accepted))
    }
}
