// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Legacy settings conversion (IF §47). The plugin drops the two 1.x limits keys from the rewritten bag
//! and reports numeric values via `CORE_CFG(LIMITS)`, using 1 for the historical effective value of zero.
//! The pinned core accepts that record in `ConvertUnstamped` and refuses it in `Canonical` open. Core's
//! canonical serving path uses its own default limits.
//!
//! A `[name, value]` header becomes an object. Core lifts a 1.x literal value into a secret file
//! (`CORE_CFG(LIFT)`). A header 1.5.5 left out stays out. A current bag (`{url}` or `{url, auth_header}`
//! with a handle) needs no rewrite.

use busbar_plugin_sdk::export::{self, CustodyRec, CUSTODY_ACCEPTED};
use busbar_plugin_sdk::records::{core_cfg, settled, Full, Out, Writer};
use busbar_plugin_sdk::secure::SecureVec;

use crate::config::Parsed;

/// Core's bounds on `limits` (IF §12.22).
const MAX_TIMEOUT_MS: u64 = 600_000;
const MAX_INFLIGHT: u64 = 65_535;

/// `CORE_CFG(LIMITS, "", {...})`: 1.x's `delivery_timeout_secs` as `timeout_ms` and `max_inflight_deliveries` as
/// `max_inflight` (0 was effectively 1); no key, no fragment. A refusal names the key and its bound, never
/// the operator's value.
pub fn limits(p: &Parsed) -> Result<Option<String>, &'static str> {
    let timeout_ms = match p.timeout_secs {
        None => None,
        Some(0) => return Err("settings.delivery_timeout_secs must be >= 1"),
        Some(secs) => Some(secs.checked_mul(1000).filter(|ms| *ms <= MAX_TIMEOUT_MS).ok_or(
            "settings.delivery_timeout_secs must be <= 600: core bounds an instance's limits.timeout_ms at 600,000",
        )?),
    };
    if p.max_inflight.is_some_and(|n| n > MAX_INFLIGHT) {
        return Err("settings.max_inflight_deliveries must be <= 65,535: core bounds an instance's limits.max_inflight");
    }
    Ok(match (timeout_ms, p.max_inflight.map(|n| n.max(1))) {
        (Some(ms), Some(n)) => Some(format!("{{\"timeout_ms\":{ms},\"max_inflight\":{n}}}")),
        (Some(ms), None) => Some(format!("{{\"timeout_ms\":{ms}}}")),
        (None, Some(n)) => Some(format!("{{\"max_inflight\":{n}}}")),
        (None, None) => None,
    })
}

/// The JSON Pointer of the one position a 1.x literal secret can sit in the canonical bag, as the JSON string
/// `CORE_CFG(LIFT)` carries (quotes included).
const LIFT_POINTER: &str = "\"/auth_header/value\"";

/// What `open` hands core beside INSTANCE.
pub struct Settled {
    /// The canonical bag, when the bag `open` was given was an older shape.
    pub config: Option<SecureVec>,
    /// The `limits` object (JSON), when the older bag held a numeric limit.
    pub limits: Option<String>,
    /// The CONFIG's header value is a 1.x literal: core lifts it.
    pub lift: bool,
}

impl Settled {
    /// CONFIG, CORE_CFG(LIMITS), CORE_CFG(LIFT), then (an export instance) its custody ceiling last: a 2xx from
    /// the receiver is ACCEPTED, the highest level this sink reaches whatever its settings.
    pub fn write(&self, w: &mut Out<'_>) -> Result<(), Full> {
        if let Some(bag) = &self.config {
            settled::config(w, bag)?;
            if let Some(limits) = &self.limits {
                settled::core_cfg(w, core_cfg::LIMITS, "", limits.as_bytes())?;
            }
            if self.lift {
                settled::core_cfg(w, core_cfg::LIFT, "", LIFT_POINTER.as_bytes())?;
            }
        }
        w.put_pod(
            export::tag::CUSTODY,
            &CustodyRec {
                level: CUSTODY_ACCEPTED,
                recheck_s: 0,
            },
        )
    }
}
