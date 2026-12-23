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

const KEY_DOMAIN: &[u8] = b"busbar.export.idempotency.v2\0";

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn write_hex_lower(bytes: &[u8], out: &mut [u8]) {
    debug_assert_eq!(out.len(), bytes.len() * 2);
    let (pairs, _) = out.as_chunks_mut::<2>();
    for (&byte, pair) in bytes.iter().zip(pairs) {
        pair[0] = HEX_LOWER[usize::from(byte >> 4)];
        pair[1] = HEX_LOWER[usize::from(byte & 0x0f)];
    }
}

/// The deployment ID that scopes every key; `F_BUSY` with `Retry-After: 1` until the host stamps it.
pub fn stamped(deployment: Option<[u8; 16]>) -> Result<[u8; 16], Fail> {
    deployment.ok_or_else(|| {
        Fail::failed_because(
            failed::F_BUSY,
            "the request-log webhook waits for the deployment to be stamped",
        )
        .with_fact(fact::FACT_RETRY_AFTER_S, 1)
    })
}

/// One delivery's `Idempotency-Key`s, written in place: `<32-hex-mac>-<16-hex-delivery>-<decimal-line>`
/// (max 60 bytes).
///
/// A delivery ID is not unique in a deployment (each process counts from 1), so the MAC covers the line:
/// different lines never share a key, and a resend of the same set reuses its keys.
pub struct DeliveryKey {
    deployment: [u8; 16],
    delivery: u64,
    text: [u8; 60],
}

impl DeliveryKey {
    pub fn new(deployment: [u8; 16], delivery: u64) -> Self {
        let mut text = [0; 60];
        text[32] = b'-';
        write_hex_lower(&delivery.to_be_bytes(), &mut text[33..49]);
        text[49] = b'-';
        Self {
            deployment,
            delivery,
            text,
        }
    }

    /// The key of `line` at `index`; `mac` is HMAC-SHA256 cut to 16 bytes, over the concatenated parts.
    pub fn line(
        &mut self,
        mac: impl FnOnce(&[u8], &[&[u8]]) -> Option<[u8; 16]>,
        url: &str,
        index: u32,
        line: &[u8],
    ) -> Result<&[u8], Fail> {
        // The URL holds no NUL and the integers are fixed-width, so no two inputs concatenate alike.
        let parts: [&[u8]; 6] = [
            KEY_DOMAIN,
            url.as_bytes(),
            b"\0",
            &self.delivery.to_be_bytes(),
            &index.to_be_bytes(),
            line,
        ];
        let mac = mac(&self.deployment, &parts).ok_or_else(|| {
            Fail::failed_because(
                failed::F_INTERNAL,
                "the request-log webhook could not derive its delivery key",
            )
        })?;
        write_hex_lower(&mac, &mut self.text[..32]);
        let mut decimal = itoa::Buffer::new();
        let digits = decimal.format(index).as_bytes();
        let end = 50 + digits.len();
        self.text[50..end].copy_from_slice(digits);
        Ok(&self.text[..end])
    }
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

/// The answer of a delivery that stopped at `line`: `fail` when nothing was consumed, else the prefix count.
pub fn stopped(line: u32, fail: Fail) -> Result<u64, Fail> {
    if line == 0 {
        Err(fail)
    } else {
        Ok(u64::from(line))
    }
}
