// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open`'s own conversion of an older bag (IF §47; called only from `open`, `check` and `settled`): 1.x's two
//! limits keys leave the bag for core's `limits` as `CORE_CFG(LIMITS)`, the `[name, value]` header becomes the
//! object, a 1.x literal header value is handed to core to lift into a secret file (`CORE_CFG(LIFT)`), a zero
//! in-flight bound becomes the 1 it effectively was, and a header 1.5.5 left out is left out here. A current bag
//! (`{url}` or `{url, auth_header}` with a handle) converts to nothing and writes nothing.

use busbar_plugin_abi::export::{self, CustodyRec, CUSTODY_ACCEPTED};
use busbar_plugin_abi::records::{core_cfg, settled, Full, Out, Writer};

use crate::config::Parsed;

/// Core's bounds on `limits` (IF §12.22).
const MAX_TIMEOUT_MS: u64 = 600_000;
const MAX_INFLIGHT: u64 = 65_535;

/// `CORE_CFG(LIMITS, "", {...})`: 1.x's `delivery_timeout_secs` as `timeout_ms` and `max_inflight_deliveries` as
/// `max_inflight` (0 was effectively 1); no key, no fragment. The refusal names the key, never a value of the
/// operator's other than the bound.
pub fn limits(p: &Parsed) -> Result<Option<String>, &'static str> {
    let _ = p;
    todo!("limits")
}

/// The JSON Pointer of the one position a 1.x literal secret can sit in the canonical bag.
const LIFT_POINTER: &str = "\"/auth_header/value\"";

/// What `open` hands core beside INSTANCE.
#[derive(Default)]
pub struct Settled {
    /// The canonical bag, when the bag `open` was given was an older shape.
    pub config: Option<Vec<u8>>,
    /// The `limits` object (JSON), when the older bag held a limits key.
    pub limits: Option<String>,
    /// The CONFIG's header value is a 1.x literal: core lifts it.
    pub lift: bool,
}

impl Settled {
    /// CONFIG, CORE_CFG(LIMITS), CORE_CFG(LIFT), then (an export instance) its custody ceiling last: a 2xx from
    /// the receiver is ACCEPTED, the highest level this sink reaches whatever its settings.
    pub fn write(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let _ = w;
        todo!("settled")
    }
}
