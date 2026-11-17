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
use busbar_plugin_abi::records::{Reply, Writer};
use busbar_plugin_abi::secure::SecureVec;

/// BUSBAR-7070: the host refused the target.
pub const DISABLED: u16 = 7070;
/// BUSBAR-7071: a line was dropped (the receiver answered a status that will not pass).
pub const NON_2XX: u16 = 7071;
/// BUSBAR-7072: a transport failure.
const TRANSPORT_ERROR: u16 = 7072;
/// The error numbers this plugin may raise (D_ERRORS, strictly ascending).
pub const ERRORS: &[u16] = &[DISABLED, NON_2XX, TRANSPORT_ERROR];

/// The most of a receiver's answer body the sink reads (it reads none of it; the cap bounds what the host holds).
pub const RESPONSE_CAP: u64 = 4096;

/// The non-empty lines of a batch, in order, each newline found with SIMD.
pub struct Lines<'a> {
    rest: &'a [u8],
}

pub fn lines(batch: &[u8]) -> Lines<'_> {
    Lines { rest: batch }
}

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        while !self.rest.is_empty() {
            let end = memchr::memchr(b'\n', self.rest).unwrap_or(self.rest.len());
            let line = &self.rest[..end];
            self.rest = self.rest.get(end + 1..).unwrap_or(&[]);
            if !line.is_empty() {
                return Some(line);
            }
        }
        None
    }
}

/// The `Idempotency-Key` of line `i` of delivery `delivery`: `(delivery, i)` names the line across resends.
pub fn idempotency_key(prefix: &[u8; 16], delivery: u64, i: u64) -> String {
    let _ = prefix;
    format!("{delivery}-{i}")
}

/// The instance's key prefix, or why `deliver` cannot send yet.
pub fn prefix_for(
    deployment: Option<[u8; 16]>,
    mac: impl FnOnce(&[u8], &[u8]) -> Option<Vec<u8>>,
    url: &str,
) -> Result<[u8; 16], Fail> {
    let _ = (deployment, mac, url);
    Ok([0; 16])
}

/// What the receiver's answer means for one line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// 2xx: the receiver took it.
    Sent,
    /// A status that will not pass on a resend: the line is dropped and warned (BUSBAR-7071).
    Dropped(u16),
    /// A status that may pass (408, 425, 429, 5xx): the batch stops here. `retry_after_s` is the receiver's
    /// `Retry-After` in seconds, as it said it.
    Retry {
        status: u16,
        retry_after_s: Option<u64>,
    },
}

/// The `Retry-After` header as delta-seconds (an HTTP-date is not read).
pub fn retry_after(headers: &[(String, SecureVec)]) -> Option<u64> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
        .and_then(|v| v.trim().parse().ok())
}

pub fn verdict(status: u16, headers: &[(String, SecureVec)]) -> Verdict {
    match status {
        200..=299 => Verdict::Sent,
        408 | 425 | 429 | 500..=599 => Verdict::Retry {
            status,
            retry_after_s: retry_after(headers),
        },
        other => Verdict::Dropped(other),
    }
}

/// The Fail a stopped batch carries: the receiver's status and `Retry-After` as facts, never a decision.
pub fn upstream_fail(target: &str, status: u16, retry_after_s: Option<u64>) -> Fail {
    let fail = Fail::failed_because(
        failed::F_UPSTREAM,
        format!("request-log webhook {target} answered status {status}"),
    )
    .with_error(NON_2XX)
    .with_fact(fact::FACT_BACKEND_STATUS, u64::from(status));
    match retry_after_s {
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

/// `deliver`'s answer: `ACK{accepted}` (a prefix; no CUSTODY, so ACCEPTED: a 2xx is the receiver's receipt). A
/// batch that stopped before its first line was taken answers the stop's Fail instead, so core backs off.
pub fn answer(accepted: u64, stop: Option<Fail>) -> Result<Reply, Fail> {
    if accepted == 0 {
        if let Some(fail) = stop {
            return Err(fail);
        }
    }
    let mut reply = Reply::with_capacity(24);
    reply.put_pod(export::tag::ACK, &Ack { accepted })?;
    Ok(reply)
}
