// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The door's `migrate` conversion for webhook settings, reachable only from `migrate`.

use crate::wipe_probe;
use crate::{framing_words, header_builds, is_framing, Settings};
use busbar_contract::abi::sdk::cred::SettingsValue;
use busbar_contract::abi::sdk::migrate::{Migrate, Migrated};

/// The migration's report line when it removes an `auth_header` 1.6.0 refuses.
pub(crate) const REMOVED_AUTH_HEADER: &str =
    "removed settings.auth_header: 1.6.0 does not send it, as it \
     cannot be sent as an HTTP header (its name or value is not a valid HTTP header), which 1.6.0 \
     refuses at validation and open";

/// The migration's report line when it removes an `auth_header` named for a framing or connection
/// field, which the http framer states itself ([`framing_words`]).
pub(crate) fn removed_framing_header(name: &str) -> String {
    format!(
        "removed {}, which 1.6.0 refuses at validation and open",
        framing_words(name)
    )
}

/// The migration receipt for making a historical zero limit's effective value explicit.
pub(crate) const MIGRATED_ZERO_INFLIGHT: &str =
    "changed settings.max_inflight_deliveries: 0 -> 1 (preserves the historical effective per-instance limit)";

/// Migrates webhook settings once, before validation: make the effective zero limit explicit and
/// remove an auth header that validation refuses. This entry is not part of the serving runtime.
pub(crate) struct Migration;

impl Migrate for Migration {
    type Kind = busbar_contract::plugin::markers::ExportKind;
    fn migrate(mut settings: serde_json::Value, _: &str) -> Migrated {
        let mut report = Vec::new();
        if let Some(bound) = settings
            .get_mut("max_inflight_deliveries")
            .filter(|bound| bound.as_u64() == Some(0))
        {
            *bound = serde_json::Value::from(1);
            report.push(MIGRATED_ZERO_INFLIGHT.to_string());
        }
        if auth_header_unbuildable(&settings) {
            let framing = settings
                .pointer("/auth_header/name")
                .or_else(|| settings.pointer("/auth_header/0"))
                .and_then(serde_json::Value::as_str)
                .filter(|n| is_framing(n))
                .map(removed_framing_header);
            let removed = settings
                .as_object_mut()
                .and_then(|section| section.remove("auth_header"));
            if let Some(value) = removed {
                wipe_probe::watch_value("removed migration header", &value);
                drop(SettingsValue::from(value));
                report.push(framing.unwrap_or_else(|| REMOVED_AUTH_HEADER.to_string()));
            }
        }
        Migrated::new(settings, report, Vec::new())
    }
}

/// Whether `settings` are refused at validation for their auth header ([`instance_checks`]), a
/// referenced value read as one that builds.
fn auth_header_unbuildable(settings: &serde_json::Value) -> bool {
    let mut probe = SettingsValue::from(settings.clone());
    wipe_probe::watch_value("migration probe JSON", &probe);
    // The section as written: a reference (`{env:}`, `{file:}`, `{module:}`) in either declared
    // reference-capable field is not resolved yet, so it stands in as text for the probe.
    for field in ["/url", "/auth_header/value", "/auth_header/1"] {
        if let Some(value) = probe.pointer_mut(field).filter(|v| v.is_object()) {
            *value = {
                let old = std::mem::replace(value, serde_json::Value::Null);
                drop(SettingsValue::from(old));
                serde_json::Value::String(String::new())
            };
        }
    }
    <Settings as serde::Deserialize>::deserialize(&*probe)
        .is_ok_and(|s| s.auth_header.as_ref().is_some_and(|h| !header_builds(h)))
}
