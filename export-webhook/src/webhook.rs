// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance: `open` (with its own conversion), `check`, `describe` and `deliver`. Red: the bodies wait.

use busbar_plugin_abi::export::Export;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{Full, Out, Reply};

/// One opened instance.
pub struct Webhook;

impl Open for Webhook {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let _ = (h, config);
        todo!("W1-P-EXPORT-WEBHOOK: open")
    }
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let _ = w;
        todo!("settled")
    }
    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let _ = (config, ends);
        todo!("check")
    }
    fn describe(d: &mut Describe<'_>) {
        let _ = d;
        todo!("describe")
    }
}

impl Export for Webhook {
    async fn deliver(
        &self,
        h: &'static Host,
        stream: u32,
        delivery: u64,
        attempt: u32,
        batch: ChainBytes,
    ) -> Result<Reply, Fail> {
        let _ = (h, stream, delivery, attempt, batch);
        todo!("deliver")
    }
}
