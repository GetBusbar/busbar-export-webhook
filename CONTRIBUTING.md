# Contributing to busbar-export-webhook

Thanks for your interest in improving `busbar-export-webhook`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `export-webhook/` holds the plugin's logic and `export-webhook-plugin/` is the thin `cdylib` that packages it as a droppable `kind: export` plugin. busbar itself is a git dependency
that follows the `engine-green` tag named in `.busbar-ref`; `Cargo.lock` records the exact commit it
resolved to (the pin), and `--locked` holds it. The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the pin); change them there, not here.

## This repo tests itself against busbar

Internal CI tests against the busbar commit `Cargo.lock` records for that tag. It runs formatting,
strict Clippy, dependency checks and this repository's ordinary Rust tests. The Rust tests exercise
the linked plugin. A separate, required conformance run loads the release library through Busbar's
plugin loader and exercises describe, open and delivery. A missing or unloadable library fails that run.

Keep product assertions in this repository. Exercise both actual loading paths and retain negative
cases that distinguish a refused input or failed operation from success. There is no shared kind
script or generated host adapter. Configure any real service backends and existing test-only
features in this repository's registry entry; test-image features do not change production builds.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## Before you open a pull request

Run both suites on Linux with `busbar-plugin-conformance` on `PATH`, built from the busbar commit in
the `busbar-plugin-sdk` source of `Cargo.lock`, not from wherever the `engine-green` tag currently points.
Run conformance immediately after the release build so the runner sees the `dropped-in` artifact.

```bash
set -e
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p busbar-export-webhook-plugin --lib --features dropped-in
BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_export_webhook_plugin.so"
busbar-plugin-conformance --image "$BUSBAR_PLUGIN_CDYLIB" --kind export \
  --cases testing/conformance/cases.toml --out target/conformance
cargo test --release --workspace --locked
```

The README's Tests section names any live backend the full suite needs. Add or update
tests for any behavior change, and update the README when you change behavior or
config. Keep commits focused and describe what changed, why, and how it was verified.
