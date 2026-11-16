// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Checks the Statement strings by their bytes.

use busbar_export_webhook::{ALIAS, NAME};

/// The bytes of one Statement string, as the loader's rendering of the linked door reads it.
fn bytes(s: &str) -> &[u8] {
    s.as_bytes()
}

#[test]
fn the_statement_names_the_plugin_its_alias_and_its_target_by_bytes() {
    // The actual linked door's Statement, rendered by the loader and read back.
    let rendered =
        busbar_plugin_test::rendering_of(busbar_export_webhook::door).expect("statement renders");
    let statement =
        busbar_contract::abi::mechanism::rendering::read(&rendered).expect("the rendering reads");
    assert_eq!(bytes(&statement.name), NAME.as_bytes());
    assert_eq!(NAME, "busbar-export-webhook");
    // Each rewrite reads `(class, from, to)`.
    let rewrites = &statement.rewrites;
    assert_eq!(rewrites.len(), 1);
    assert_eq!(bytes(&rewrites[0].1), ALIAS.as_bytes());
    assert_eq!(ALIAS, "request-log-webhook");
    let needs = &statement.needs;
    assert_eq!(needs.len(), 1);
    assert_eq!(bytes(&needs[0].target_from), b"settings.url");
    assert_eq!(bytes(&needs[0].transport), b"http");
    let secrets = &statement.secret_refs;
    assert_eq!(secrets.len(), 1);
    assert_eq!(bytes(&secrets[0]), b"auth_header.value");
}
