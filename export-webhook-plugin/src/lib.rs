// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Droppable `cdylib` plugin exporting `busbar_plugin` for `request-log-webhook`.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_export_webhook::PLUGIN;

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_export_webhook::PLUGIN);
