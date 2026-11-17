// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **`busbar-export-webhook`**: the request-log WEBHOOK sink as a `kind: export` plugin on the MIN-3 interface
//! (`busbar-plugin-abi`): `export.<name>.module: request-log-webhook`. One header, [`PLUGIN`], linked into the
//! binary as a compiled-in row or exported by the sibling `busbar-export-webhook-plugin` cdylib as its one symbol.
//!
//! Core owns everything around the POST: batching, the delivery's identity, retries and backoff, the per-delivery
//! timeout and the in-flight bound (`limits`), the egress and TLS judgement of the target, and the secret's
//! custody. The sink states the one endpoint it will FETCH, POSTs each line of a `logs` batch as the compact JSON
//! line it is, with `content-type: application/json`, the URL's userinfo as `Authorization: Basic` (the userinfo
//! never rides in the URL), the instance's optional `auth_header`, and `Idempotency-Key: <prefix>-<delivery>-<line>`
//! (the prefix an HMAC keyed by the deployment id over the target URL), and
//! answers how many lines (a prefix) the receiver took. A 2xx is the receiver's receipt (ACCEPTED, the default
//! custody).
//!
//! **Settings** (`open` is the migration, IF §47): `url` (a reference-capable plain value) and `auth_header`
//! (`{ name, value }`, the value a secret). 1.x's `delivery_timeout_secs` and `max_inflight_deliveries` are
//! converted by `open` into core's `limits` (`CORE_CFG(LIMITS)`) and leave the bag.
//!
//! No `unsafe`: the image's one `unsafe` token is the SDK's own `export!` in the cdylib crate.

#![deny(unsafe_code)]

mod config;
mod migrate;
mod post;
mod target;
mod webhook;

pub use post::ERRORS;
pub use webhook::Webhook;

busbar_plugin_abi::plugin!(Export, Webhook, former_names: "request-log-webhook");

#[cfg(test)]
mod tests;
