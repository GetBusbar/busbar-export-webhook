// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Legacy 1.x settings rewrite and `CORE_CFG(LIMITS)` / `CORE_CFG(LIFT)` emission.

use busbar_plugin_sdk::typed::export::{Custody, ExportSettled};
use busbar_plugin_sdk::typed::{CoreSection, Full, SecureVec, Settled as Out};

use crate::config::Parsed;

const MAX_TIMEOUT_MS: u64 = 600_000;
const MAX_INFLIGHT: u64 = 65_535;

/// Converts legacy limits (`delivery_timeout_secs` 1..=600, `max_inflight_deliveries` 0..=65535
/// with 0 mapped to 1) into `CORE_CFG(LIMITS)` JSON without echoing operator values.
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

/// JSON-encoded JSON Pointer for `CORE_CFG(LIFT)` of a legacy literal header value.
const LIFT_POINTER: &str = "\"/auth_header/value\"";

pub struct Settled {
    pub config: Option<SecureVec>,
    pub limits: Option<String>,
    pub lift: bool,
}

impl Settled {
    /// Emits `CONFIG`, `CORE_CFG(LIMITS)`, `CORE_CFG(LIFT)`, then custody ceiling (`Accepted`) last.
    pub fn write(&self, w: &mut Out<'_, '_>) -> Result<(), Full> {
        if let Some(bag) = &self.config {
            w.config(bag)?;
            if let Some(limits) = &self.limits {
                w.core(CoreSection::Limits, "", limits.as_bytes())?;
            }
            if self.lift {
                w.core(CoreSection::Lift, "", LIFT_POINTER.as_bytes())?;
            }
        }
        w.custody(Custody::Accepted, 0)
    }
}
