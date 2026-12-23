# busbar-export-webhook

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-export-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

The request-log webhook sink for Busbar: a `kind: export` plugin (canonical name `busbar-export-webhook`, module
alias `request-log-webhook`) that POSTs each request-log line to an operator-configured URL through the host's
FETCH step. It is **not** linked into the default Busbar 1.6.0 binary; it ships as a signed plugin tarball that
you drop into `plugins.dir`.

| kind | module alias | crates | busbar | license |
|---|---|---|---|---|
| `export` | `request-log-webhook` | `busbar-export-webhook` (logic), `busbar-export-webhook-plugin` (cdylib) | 1.6.0 | Apache-2.0 |

## Installation (Busbar 1.6.0)

Place the signed `busbar-export-webhook` tarball in the plugin directory and enable plugin loading:

```yaml
plugins:
  enabled: true
  dir: plugins
```

Busbar verifies first-party signed tarballs automatically against its embedded release trust roots (see
[verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md)); no extra trust configuration is
needed. `busbar --list-plugins` inventories the tarballs in `plugins.dir`, and `busbar --validate` dry-checks the
configuration:

```sh
busbar --list-plugins
busbar --validate
```

Before the dry check, Busbar resolves a secret-backed `settings.url` to its plain string. The dry check validates
the settings shape but does not fetch or validate the `auth_header` value; that value is fetched and validated
when the instance opens.

The cdylib exports exactly one symbol, `busbar_plugin` (via the SDK's `export!`), and only when built with the
`dropped-in` feature. A Busbar build that links the logic crate directly carries no symbol.

## Configuration

Each instance is a named entry in the `export:` map:

```yaml
export:
  audit-webhook:
    module: request-log-webhook
    settings:
      url: https://hooks.example/ingest?k=1
      auth_header:
        name: Authorization
        value: { env: WEBHOOK_AUTHORIZATION }
```

Settings (unknown keys are refused; the schema is [`export-webhook/settings.schema.json`](export-webhook/settings.schema.json)):

| key | type | default | meaning |
|---|---|---|---|
| `url` | string | required | The webhook target. Use `https://`. The parser also accepts the HTTP scheme, but delivery uses core's `OPEN_WEB` egress class, which requires HTTPS, and remains subject to core's egress and TLS policy. May be a secret reference (`env`, `file` or `module`), which core resolves to the plain string. Userinfo becomes an `Authorization: Basic` header (see [Security](#security)). |
| `auth_header` | `{ name, value }` or null | none | One extra header sent on every POST. `value` is a secret reference; core binds it to a handle; the plugin fetches it when the instance opens and again for each delivery that holds at least one record and passes the stream, deployment-stamp, and batch framing and count checks, never retaining it. `name` must be a non-empty RFC 9110 token (at most 65,535 bytes); the resolved value may hold no control byte other than tab. Null omits the header. |

Refused `auth_header` names (case-insensitive):

- Framing and connection fields: `content-length`, `transfer-encoding`, `host`, `connection`, `te`, `upgrade`,
  `trailer`, `keep-alive`, `proxy-connection`. Refused in current settings; in 1.x settings the header is
  omitted with a warning instead (see [Migrating 1.x settings](#migrating-1x-settings)).
- Fields the plugin generates (always refused): `content-type`, `idempotency-key`, and `authorization` when the URL supplies Basic
  credentials.
- Core's sealed-value metadata (always refused): `busbar-sealed-fields`, `busbar-sealed-query`.

A refusal names the field and never echoes its value.

## Behavior

The sink carries only the `logs` stream. Busbar core owns batching, delivery identity, retry, per-delivery deadlines,
queue admission, egress and TLS policy, and secret custody. Canonical serving uses core's defaults, including a
30-second deadline per delivery call, with a bounded queue of waiting lines and one delivery call at a time per
instance.

**Busbar 1.6.0 core offers each set of lines once.** It does not offer unacknowledged lines again: it drops them and
counts them in `busbar_export_dropped_total`. One failed POST can therefore drop the rest of a batch (up to 256
lines). The sink keeps the retry contract below (stable keys, prefix acknowledgements, retry facts) for a core that
does offer them again.

### Requests

Each line is POSTed in order, as the compact JSON line it is, with:

- `authorization: Basic …` when the URL carries userinfo (the userinfo itself never rides in the URL);
- `content-type: application/json`;
- the optional `auth_header`;
- `idempotency-key: <mac>-<delivery>-<line>`.

`<delivery>` is core's delivery ID as 16 hex digits and `<line>` is the record's decimal index in that set. `<mac>` is
the first 16 bytes, as 32 lowercase hex digits, of HMAC-SHA256 keyed by the deployment ID over these bytes in order:
the ASCII string `busbar.export.idempotency.v2`, one zero byte, the normalized FETCH URL (no userinfo, no fragment),
one zero byte, the delivery ID (8 bytes, big-endian), the line index (4 bytes, big-endian), and the POST body.

Core numbers deliveries from 1 in every process, so a restart, or a second node on the same store, repeats delivery
IDs. The MAC covers the record, so different records get different keys, and resending the same set reuses its keys.
Only a byte-identical record at the same delivery ID and index repeats a key. A delivery before the deployment is
stamped returns `F_BUSY` with a `Retry-After` of 1 s and sends nothing.

**One record, two keys.** A record that core offers again as part of another set has another delivery ID or index, so
it arrives with a different `Idempotency-Key`. Receivers that need to suppress such duplicates should also
deduplicate by a stable, unique event ID in the log record when available.

Every POST is status-only: the host returns the response status and headers and closes the connection without
reading the response body. Empty records are not POSTed but still count toward the acknowledged prefix. A batch
that does not frame as one text record per line, or does not hold the line count core stated, is refused whole
(`R_INVALID`) before any line is sent.

### Answers

A 2xx is the receiver's receipt (custody `ACCEPTED`). `ACK{accepted}` counts the consumed prefix: delivered and
empty records. A refused line is never counted as delivered.

- **408, 425, 429, 5xx, or a transport failure** stops the batch at that line. With no records consumed, the
  sink returns the failure with its facts: for an HTTP status, the status and any valid `Retry-After`
  (delta-seconds only: ASCII digits that fit in an unsigned 64-bit integer, optional surrounding spaces or
  tabs). Core drops the set with reason `attempts_exhausted`.
- **Any other non-2xx** (for example 400, 401, 403, 404, 413, 422) is a permanent refusal and also stops the batch
  at that line. With no records consumed, the sink answers `REFUSED` (`R_DENIED`, diagnostic 7071) and core drops
  the set with reason `refused`.
- **Host refusal of the target** with an empty prefix returns `REFUSED` with diagnostic 7070. Timeouts,
  unreachable or TLS failures, and size or quota limits with an empty prefix return `FAILED` with diagnostic
  7072.
- **After consuming records**, each of these stops reports only the prefix count, with no diagnostic in the answer.
  Core drops the lines after the prefix with reason `refused`, whatever stopped the batch.

Each of these stops logs one warning, whether or not records were consumed: the cause, the masked target, the index
of the line it stopped at and, except for a retryable HTTP status, the diagnostic number. Core keeps neither the text
nor the number of the answer, so this warning is where the cause shows.

### Diagnostics

Defined in [docs/diagnostics.json](docs/diagnostics.json):

| code | meaning |
|---|---|
| `BUSBAR-busbar-export-webhook-7070` | The host refused the webhook target (egress or transport policy). Fix `url`. |
| `BUSBAR-busbar-export-webhook-7071` | A permanent (non-retryable, non-2xx) HTTP status refused a line, and the sink stopped there. Core drops that line and the rest of its set. |
| `BUSBAR-busbar-export-webhook-7072` | Transport error (connection, timeout, TLS, DNS) or a size or quota limit. |
| `BUSBAR-busbar-export-webhook-7109` | Retired: a reload no longer cuts a delivery in flight. |

Watch `busbar_export_dropped_total` under both reasons: `attempts_exhausted` counts sets that failed on their first
line, and `refused` counts receiver refusals and also every line after a delivered prefix, outages included. The
sink's warnings tell them apart.

## Security

- **URL credentials.** Userinfo is removed from the destination and percent-decoded into an
  `Authorization: Basic` value held in zeroizing storage. A userinfo that cannot be sent as written is refused,
  never dropped or shortened: a username or password that does not decode to UTF-8, a `:` in the decoded
  username, an ASCII control character in either, a raw tab, CR or LF in an authority that holds userinfo, or an
  explicit empty userinfo (`https://@host/`, `https://:@host/`), which would otherwise silently downgrade to an
  unauthenticated request. The refusal names `settings.url` and omits the credential.
- **Ambiguous URLs.** A URL with credentials must use the `scheme://` authority spelling (HTTPS, or the HTTP scheme the parser also accepts); a literal
  `@` after the authority, or more than one in it, is refused. Percent-encode reserved delimiters in credentials.
- **Fragments** are removed from the FETCH destination and from the idempotency-key input.
- **Secrets in custody.** The URL, Basic credentials and the resolved header value live in wiped buffers. Userinfo is
  cut from the URL before it is parsed, so the URL parser never holds the credential. The
  `auth_header` secret is fetched when the instance opens and for each delivery that holds at least one record
  and passes the stream, deployment-stamp, and batch framing and count checks (a delivery that fails any of
  those checks, or holds zero records, skips the lookup); it is never retained.
- **Masked logs.** Log lines name the target by scheme, a `***@` marker for userinfo, host and port; a non-root
  path is shown as `/***` and a query as `?***`.
- **No `unsafe`.** Both crates `forbid(unsafe_code)`; the image's only `unsafe` token is the SDK's own `export!`
  expansion.

Signed-plugin verification is described in Busbar's
[verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md) and
[plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md). To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## Migrating 1.x settings

For upgrade context see the [1.6 migration guide](https://getbusbar.com/docs/migration-1-6/). For an unstamped
deployment, `open` accepts 1.x settings and rewrites them to the canonical bag (`url` and `auth_header`):

- `delivery_timeout_secs` (1–600) is removed and reported to core as `timeout_ms` (milliseconds) in
  `CORE_CFG(LIMITS)`; `max_inflight_deliveries` (0–65,535) is removed and reported as `max_inflight`, with `0`
  reported as `1`. Out-of-range values are refused with the key named. Core accepts that record only during
  unstamped conversion and refuses it in canonical open; canonical serving uses core's defaults regardless.
- Explicit null limit keys are removed without setting a core limit and do not relax current header validation.
- The `[name, value]` header pair becomes `{ name, value }`. When a 1.x literal header value is kept in the
  rewritten bag, the plugin emits `CORE_CFG(LIFT)` and core lifts it into a secret file; an omitted header emits
  no `LIFT`.
- When a bag has a numeric legacy limit, a header pair, or a literal header value, a header whose name is a
  framing or connection field or not a valid token, or whose value cannot be sent, is omitted with a warning (as
  1.x did) rather than refused. Generated-field and sealed-metadata names are still refused, and a failed secret
  lookup for the header value still fails the open.

A current bag needs no rewrite.

## Testing

- Unit tests (`export-webhook/src/tests.rs`): the settings grammar and its refusals, the target, the lines, the
  verdict table, the answer and the error list.
- Wire golden (`export-webhook-plugin/tests/wire_golden.rs`): a byte-for-byte transcript of describe, check,
  open and delivery on an unstamped deployment, including the `F_BUSY` response before any FETCH.
- FETCH golden (`export-webhook-plugin/tests/every_line_posted.rs`): the stamped host checks that each
  scripted FETCH reply is consumed by the expected POST. It compares the final status and wire bytes against
  `fetch_golden.txt` for full and partial ACKs, refusals, retry metadata and transport errors.
- Stamped delivery (`export-webhook-plugin/tests/every_line_posted.rs`): on a stamped deployment, every line is
  POSTed in order with the auth header and its `Idempotency-Key`, each delivery is acknowledged whole, and a
  zero-record delivery acknowledges 0 without a secret lookup. Different lines under one delivery ID and
  index get different keys, a malformed batch is refused before any POST, and every stop logs its cause.
- Conformance cases ([`testing/conformance/cases.toml`](testing/conformance/cases.toml)), run against the built
  release image through the real loader: the export suite, migration, the settings, header and credential
  refusals, and the exact POST requests, acks, refusals, logs and deployment behavior of `deliver`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
