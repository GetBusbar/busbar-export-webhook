// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! (ew1) The door's `migrate` conversion lives in `src/migrate.rs`, reachable only from `migrate`:
//! `impl Migrate for Migration` and its four helpers are not in `lib.rs`.

const MOVED: [&str; 5] = [
    "impl Migrate for Migration",
    "const REMOVED_AUTH_HEADER",
    "fn removed_framing_header",
    "const MIGRATED_ZERO_INFLIGHT",
    "fn auth_header_unbuildable",
];

#[test]
fn the_conversion_and_its_helpers_live_in_src_migrate_rs() {
    let lib = include_str!("../lib.rs");
    let migrate = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/migrate.rs"))
        .expect("src/migrate.rs exists");
    for item in MOVED {
        assert!(!lib.contains(item), "`{item}` is still in lib.rs");
        assert!(migrate.contains(item), "`{item}` is not in src/migrate.rs");
    }
}
