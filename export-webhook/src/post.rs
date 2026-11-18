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
use busbar_plugin_abi::records::{record_size, tag, RecHead, Records, Reply, Writer};
use busbar_plugin_abi::secure::SecureVec;
use std::ops::Range;

/// BUSBAR-7070: the host refused the target.
const DISABLED: u16 = 7070;
/// BUSBAR-7071: a line was dropped (the receiver answered a status that will not pass).
pub const NON_2XX: u16 = 7071;
/// BUSBAR-7072: a transport failure.
const TRANSPORT_ERROR: u16 = 7072;
/// The error numbers this plugin may raise (D_ERRORS, strictly ascending).
pub const ERRORS: &[u16] = &[DISABLED, NON_2XX, TRANSPORT_ERROR];

/// The most of a receiver's answer body the sink reads (it reads none of it; the cap bounds what the host holds).
pub const RESPONSE_CAP: u64 = 4096;

/// Why a delivered batch cannot be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unreadable {
    /// A record head or body that does not lie inside the batch.
    Framing,
    /// A record that is not generic `TEXT` (the tag is given).
    Tag(u16),
}

impl Unreadable {
    /// The refusal `deliver` answers: the batch is the host's, and nothing of it was POSTed.
    pub fn fail(self) -> Fail {
        match self {
            Unreadable::Framing => Fail::refused_because(
                refused::R_INVALID,
                "a delivered batch is one TEXT record per line; its records do not frame",
            ),
            Unreadable::Tag(found) => Fail::refused_because(
                refused::R_INVALID,
                format!(
                    "a delivered batch is one TEXT record per line; found record tag {found:#06x}"
                ),
            ),
        }
    }
}

/// One record of a delivered batch: where its body lies in the batch bytes, and where the next record starts.
pub struct Line {
    pub body: Range<usize>,
    pub next: usize,
}

/// The record at byte `at` of a delivered batch (one generic `TEXT` record per line, the body exactly the line:
/// busbar-ports `codec::export`, ruling p3-1), read in place: nothing is copied, a line holding a newline byte is
/// still the one record. `None` at the end.
pub fn line_at(batch: &[u8], at: usize) -> Result<Option<Line>, Unreadable> {
    let Some(rest) = batch.get(at..) else {
        return Err(Unreadable::Framing);
    };
    let Some(read) = Records::new(rest).next_rec() else {
        return Ok(None);
    };
    let record = read.map_err(|_| Unreadable::Framing)?;
    if record.tag != tag::TEXT {
        return Err(Unreadable::Tag(record.tag));
    }
    let size = record_size(record.body.len()).ok_or(Unreadable::Framing)?;
    let start = at + size_of::<RecHead>();
    Ok(Some(Line {
        body: start..start + record.body.len(),
        next: at + size,
    }))
}

/// A batch with any record that is not one `TEXT` record is refused whole, before a line is POSTed.
pub fn check(batch: &[u8]) -> Result<(), Unreadable> {
    let mut at = 0;
    while let Some(line) = line_at(batch, at)? {
        at = line.next;
    }
    Ok(())
}

/// The HMAC domain of the `Idempotency-Key` prefix (DES-347 r3 §2).
const KEY_DOMAIN: &[u8] = b"busbar.export.idempotency.v1";

/// The `Idempotency-Key` of line `i` of delivery `delivery`: `<prefix hex>-<delivery hex>-<i>`. `(delivery, i)`
/// names the line across resends; the prefix scopes it to one deployment and one destination.
pub fn idempotency_key(prefix: &[u8; 16], delivery: u64, i: u64) -> String {
    use std::fmt::Write as _;
    let mut key = String::with_capacity(32 + 1 + 16 + 1 + 20);
    for byte in prefix {
        let _ = write!(key, "{byte:02x}");
    }
    let _ = write!(key, "-{delivery:016x}-{i}");
    key
}

/// The instance's key prefix: the first 16 bytes of `HMAC-SHA256(key = deployment id, data = KEY_DOMAIN 0x00
/// url)`, `url` being the canonical target (DES-347 r3 §2, PM amendment B: scoped per destination, no ABI
/// change). The deployment id is the HMAC key, so the header never reveals it and no receiver can join it with
/// an opted-in `deployment_id` field. `mac` is the host's HMAC-SHA256.
///
/// While the deployment id is unreadable (boot steps 2a/2b, `--check-config`), the answer is F_BUSY with
/// Retry-After 1 s, which charges no attempt; the sink never falls back to the bare `delivery` (§2.1).
pub fn prefix_for(
    deployment: Option<[u8; 16]>,
    mac: impl FnOnce(&[u8], &[u8]) -> Option<Vec<u8>>,
    url: &str,
) -> Result<[u8; 16], Fail> {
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
    mac(&deployment, &scope)
        .and_then(|mac| {
            mac.get(..16)
                .and_then(|head| <[u8; 16]>::try_from(head).ok())
        })
        .ok_or_else(|| {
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
    Dropped(u16),
    /// A status that may pass (408, 425, 429, 5xx): the batch stops here. `retry_after_s` is the receiver's
    /// `Retry-After` in seconds, as it said it.
    Retry {
        status: u16,
        retry_after_s: Option<u64>,
    },
}

/// The `Retry-After` header as delta-seconds (an HTTP-date is not read).
fn retry_after(headers: &[(String, SecureVec)]) -> Option<u64> {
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
