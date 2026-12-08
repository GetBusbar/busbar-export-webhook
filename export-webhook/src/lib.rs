// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **`busbar-export-webhook`**: the request-log WEBHOOK sink as a `kind: export` plugin on the typed export trait: `export.<name>.module: request-log-webhook`. One header, [`PLUGIN`], linked into the
//! binary as a compiled-in row or exported by the sibling `busbar-export-webhook-plugin` cdylib as its one symbol.
//!
//! Core owns batching, delivery identity, retries and backoff, per-delivery deadlines, queue admission, egress
//! and TLS policy, and secret custody. The sink states the one endpoint it will FETCH and POSTs each compact
//! JSON line of a `logs` batch with `content-type: application/json`, the URL's userinfo as
//! `Authorization: Basic` (the userinfo never rides in the URL), the instance's optional `auth_header`, and
//! `Idempotency-Key: <prefix>-<delivery>-<line>`
//! (the prefix hex-encodes the first 16 bytes of HMAC-SHA256 keyed by the deployment ID over
//! `busbar.export.idempotency.v1`, a zero byte, and the canonical FETCH URL). A 2xx is the receiver's receipt
//! (ACCEPTED, the default custody). The ACK counts the consumed prefix (delivered and empty records). Any other
//! status outside 408, 425, 429 and 5xx is a permanent refusal: it stops the batch and, as the first record, is
//! answered REFUSED with BUSBAR-7071 (core drops it as `refused` and counts it); it is never acknowledged.
//! Core keeps the ID for a whole-set retry and offers a partial ACK's suffix under a fresh ID when attempts
//! remain.
//! A retryable HTTP status and any valid `Retry-After` delta-seconds reach core as failure facts only when the
//! sink stops before consuming a record.
//!
//! Settings are `url` (a reference-capable plain value) and `auth_header` (`{ name, value }`, the value a
//! secret). For 1.x conversion (IF §47), `open` removes `delivery_timeout_secs` and `max_inflight_deliveries`
//! from the settings rewrite and reports numbers via `CORE_CFG(LIMITS)`. At the pinned core revision,
//! `ConvertUnstamped` accepts that record and `Canonical` open refuses it. The migration-only pump is
//! discarded before reexec. Canonical serving uses core's defaults, including a 30-second delivery deadline,
//! with a bounded queue of waiting lines and one delivery call at a time per instance.
//!
//! No `unsafe`: the image's one `unsafe` token is the SDK's own `export!` expansion, outside this source.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod cold;
mod config;
mod migrate;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod post;
mod target;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod webhook;

pub use post::ERRORS;
pub use webhook::Webhook;

busbar_plugin_sdk::typed_plugin!(Export, Webhook, former_names: "request-log-webhook");

#[cfg(test)]
mod tests;
