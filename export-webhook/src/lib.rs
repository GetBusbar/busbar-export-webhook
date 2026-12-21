// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Request-log webhook export plugin (`request-log-webhook`).
//!
//! POSTs each JSON log line with a deployment-scoped `Idempotency-Key` and optional auth header,
//! ACKing the consumed prefix and reporting permanent refusals (`BUSBAR-7071`) or retryable
//! upstream failures back to core.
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
