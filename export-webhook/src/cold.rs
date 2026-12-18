// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The cold sibling of the request-path modules (`post`, `webhook`): the refusal and failure texts a
//! delivery formats only when it stops. Every fn is `#[cold]`; none loops over request data.

use busbar_plugin_sdk::typed::export::BadLine;
use busbar_plugin_sdk::typed::{fact, failed, refused, Fail, NeedErr};

use crate::post::{DISABLED, NON_2XX, TRANSPORT_ERROR};

/// The refusal a line the batch cannot give is.
#[cold]
pub(crate) fn bad_line(bad: BadLine) -> Fail {
    match bad {
        BadLine::NotALine(tag) => Fail::refused_because(
            refused::R_INVALID,
            format!(
                "a delivered batch is one TEXT record per line; found record tag {:#06x}",
                tag
            ),
        ),
        BadLine::Framing => Fail::refused_because(
            refused::R_INVALID,
            "a delivered batch is one TEXT record per line; its records do not frame",
        ),
    }
}

/// Core stated a line count the delivered batch does not hold.
#[cold]
pub(crate) fn wrong_count(lines: u32, found: u64) -> Fail {
    Fail::refused_because(
        refused::R_INVALID,
        format!("core stated {lines} lines for a delivered batch that holds {found}"),
    )
}

/// A stopped batch's failure carries the receiver's status and any delta-seconds for core's retry policy.
#[cold]
pub(crate) fn upstream_fail(target: &str, status: u16, retry_after: Option<u64>) -> Fail {
    let fail = Fail::failed_because(
        failed::F_UPSTREAM,
        format!("request-log webhook {target} answered status {status}"),
    )
    .with_fact(fact::FACT_BACKEND_STATUS, u64::from(status));
    match retry_after {
        Some(s) => fail.with_fact(fact::FACT_RETRY_AFTER_S, s),
        None => fail,
    }
}

/// A permanent refusal from the receiver, reported to core as REFUSED.
#[cold]
pub(crate) fn refused_fail(target: &str, status: u16) -> Fail {
    Fail::refused_because(
        refused::R_DENIED,
        format!("request-log webhook {target} refused the batch with status {status}"),
    )
    .with_error(NON_2XX)
}

/// The receiver's refusal precedes core's decision about the batch.
#[cold]
pub(crate) fn refused_text(target: &str, status: u16) -> String {
    format!("request-log webhook {target} answered status {status}; receiver refused this delivery")
}

/// The Fail a failed step carries. The text names the target only as the log lines do (masked).
#[cold]
pub(crate) fn step_fail(target: &str, e: NeedErr) -> Fail {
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

/// Add the field name to the SDK's classification of a failed secret lookup.
#[cold]
pub(crate) fn auth_lookup_fail(error: NeedErr) -> Fail {
    let fail = Fail::from(error);
    let text = format!(
        "could not resolve settings.auth_header.value ({})",
        fail.text()
    );
    match error {
        NeedErr::Denied | NeedErr::Absent | NeedErr::Taken => {
            Fail::refused_because(fail.code(), text)
        }
        _ => Fail::failed_because(fail.code(), text),
    }
}
