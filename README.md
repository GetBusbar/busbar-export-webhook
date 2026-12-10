<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-export-webhook

First-party signed kind:export plugin cdylib: the request-log WEBHOOK sink (module: request-log-webhook), packaged as a droppable busbar plugin. Drop the signed tarball into plugins/ and name it from an export.<name>.module: request-log-webhook block.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `export` | `request-log-webhook` | `busbar-export-webhook-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-export-webhook` is a `kind: export` busbar plugin on the plugin sdk (`busbar-plugin-sdk`). It POSTs
each request-log line (the `logs` stream), as the compact JSON line it is, to the operator's URL through the host's
FETCH step. Busbar's core owns batching, delivery identity, retry scheduling, per-delivery deadlines,
queue admission, egress and TLS policy, and secret custody. Status-only FETCH returns the response
status and headers and closes the connection without reading the response body.

For each line the plugin sends `content-type: application/json`, the Basic authorization derived from usable URL userinfo
(a userinfo never rides in the URL), the optional `auth_header`, and `Idempotency-Key: <prefix>-<delivery>-<line>`.
`<prefix>` encodes the first 16 bytes of HMAC-SHA256 as 32 lowercase hex digits. The key is the deployment ID.
The message is the ASCII string `busbar.export.idempotency.v1`, one zero byte, then the normalized FETCH URL
without userinfo or a fragment. `<delivery>` is core's ID for the line set in 16 hex digits, and `<line>` is the
record's index in that set. A delivery before the deployment is stamped returns F_BUSY with Retry-After 1 s
and sends nothing. A 2xx is the receiver's receipt (custody ACCEPTED, the default). `ACK{accepted}` counts the
consumed prefix: delivered and empty records. A permanently refused line is never counted as delivered.

- A 408, 425, 429 or 5xx answer, or a transport failure, stops the batch at that line. With no records consumed,
  the sink reports the failure and any facts. For a retryable HTTP status, those facts include the status
  and a valid `Retry-After` value. The sink reads delta-seconds only, as ASCII digits that fit in an unsigned
  64-bit integer, with optional surrounding spaces or tabs. Core keeps the delivery ID when it resends the
  whole set.
- After consuming any records, the sink reports only the prefix count on a stop. If attempts remain, core
  uses its own backoff and offers the suffix under a fresh delivery ID. Core drops the suffix when the
  attempt budget is exhausted. Both a whole-set retry and a suffix delivery increment `attempt`.
- Any other non-2xx answer (for example 400, 401, 403, 404, 413, 422) is a permanent refusal, not acceptance:
  it stops the batch at that line. As the first record of a delivery, the sink warns
  BUSBAR-busbar-export-webhook-7071 and the batch is answered REFUSED (`R_DENIED`, diagnostic 7071); core does not retry it, drops the
  remaining set with reason `refused` and counts those lines in `busbar_export_dropped_total`. After a delivered
  prefix, only that prefix is acknowledged; core offers the rest under a fresh delivery ID, where the refused
  line is POSTed once more and, refused again, reported REFUSED as above (if the attempt budget is already
  spent, core drops the rest as `attempts_exhausted`, also counted). Lines after a refused line in the same
  set are not POSTed; they are counted in the same drop.
- When the prefix is empty, a host refusal of the target returns REFUSED with diagnostic 7070. Transport
  failures such as a timeout or a size or quota limit return FAILED with diagnostic 7072. Core owns how those
  returned diagnostic fields are presented.

At the pinned core revision, delivery starts at attempt one and has at most three attempts, including any suffix
deliveries. Core uses jittered exponential backoff with a 100 ms floor and a 250 ms initial ceiling, and caps a
wait including `Retry-After` at 300 s. A returned refusal or limit failure from the active binding drops
the remaining set.

Diagnostics are documented in [docs/diagnostics.json](docs/diagnostics.json).

## Config

Configured under the `request-log-webhook` module name (`export.<name>.module: request-log-webhook`), with these
settings (unknown keys are refused):

| key | default | meaning |
|---|---|---|
| `url` | required | Use an `https://` webhook target that meets core's egress and TLS policy. The settings parser also accepts `http://`, but the host's `OPEN_WEB` FETCH class requires HTTPS for delivery. A secret reference (`{env:}`, `{file:}`, `{module:}`) is resolved to the plain string. |
| `auth_header` | none | One header, expressed as `{ name, value }` with a secret reference for `value`. The name must be an HTTP token and follow the field restrictions below. |

At the pinned core revision, canonical serving uses a 30-second deadline per delivery call. Each export
instance has a bounded queue of waiting lines and processes one delivery call at a time.

Security notes:

- The sink removes URL userinfo from the destination. It percent-decodes the username and password for Basic
  authorization. A userinfo that cannot be sent as written is refused: a username or password that does not
  decode to UTF-8, a `:` in the decoded username, or an ASCII control character in either. The refusal names
  `settings.url` and omits the credential.
- A URL with credentials must use the conventional `https://` or `http://` authority spelling. An `@` after
  the authority is refused. Percent-encode reserved delimiters in credentials.
- URL fragments are removed from the destination used for FETCH and the idempotency key. Existing settings
  with a fragment get a new key prefix while posting to the same path and query.
- Current settings refuse an `auth_header` with an invalid name or value or a framing or connection field
  name (`content-length`, `transfer-encoding`, `host`, `connection`, `te`, `upgrade`, `trailer`,
  `keep-alive`, `proxy-connection`). Current and older settings both refuse `auth_header` names that
  duplicate a plugin-generated header, regardless of case. This covers `Content-Type`, `Idempotency-Key` and
  `Authorization` when the URL produces a Basic header. Both settings shapes also refuse the names
  `busbar-sealed-fields` and `busbar-sealed-query`, regardless of case. Core reserves these names for its own
  metadata. A refusal names the field and omits its value.
- Log lines name the target by scheme, a masked userinfo marker (`***@`), host and port, with a non-root path
  shown as `/***` (root or empty paths omit the suffix) and a query as `?***`.

## Older settings

For an unstamped deployment, core's `ConvertUnstamped` open accepts the plugin's canonical settings and
`CORE_CFG(LIMITS)` record. The plugin removes the legacy keys from the settings and reports
`delivery_timeout_secs` in milliseconds as `timeout_ms` and `max_inflight_deliveries` as `max_inflight`,
using `1` for a legacy `0`.

On a stamped deployment, numeric legacy limits can pass the plugin's `CHECK`. Core refuses the
`CORE_CFG(LIMITS)` record during `Canonical` open. For an unstamped conversion, core discards the
migration-only pump before reexec. The canonical serving path uses core's defaults, including the
30-second delivery deadline, regardless of the numeric values that the plugin reported.

Explicit null limit keys are removed without setting a core limit, and current header validation still applies
when those null keys are the only legacy syntax. The `[name, value]` header pair becomes `{ name, value }`.
Core lifts a 1.x literal header value into a secret file. Migration preserves 1.5.5's omission of unbuildable
headers for bags with a numeric legacy limit, a header pair, or a literal header value, subject to the
field-name refusals above. A current bag needs no rewrite.

## Build

CI builds the cdylib in a release `--lib` step with no dev units; it exports one symbol, `busbar_plugin`
(`export!`).

## Tests

CI runs the unit tests (`export-webhook/src/tests.rs`: the settings grammar and its refusals, the target, the
lines, the verdict table, the answer and C-ERRORS) and `testing/conformance/cases.toml`, which
`busbar-plugin-conformance` (busbar-release's runner, crate `crates/busbar-release-plugin-conformance`) runs against the built release image through the real loader: the export suite,
the migration cases, the settings, header and credential refusals, and the exact POST requests, acks, refusals, logs and deployment behaviour of `deliver`. The repo has no `unsafe`.

## License

Apache-2.0. See [LICENSE](LICENSE).
