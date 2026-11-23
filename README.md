<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-export-webhook

First-party signed kind:export plugin cdylib: the request-log WEBHOOK sink (module: request-log-webhook), packaged as a droppable busbar plugin. Drop the signed tarball into plugins/ and name it from an export.<name>.module: request-log-webhook block.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `export` | `request-log-webhook` | `busbar-export-webhook-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-export-webhook` is a `kind: export` busbar plugin on the MIN-3 interface (`busbar-plugin-abi`). It POSTs
each request-log line (the `logs` stream), as the compact JSON line it is, to the operator's URL through the host's
FETCH step. The plugin never dials, retries, times a request or bounds its own concurrency: busbar's core owns the
batching, the delivery's identity, the retry schedule and breaker, the per-delivery timeout and the in-flight bound
(`limits`), the egress and TLS judgement of the target, and the secret's custody.

For each line the plugin sends `content-type: application/json`, the Basic authorization derived from usable URL userinfo
(a userinfo never rides in the URL), the optional `auth_header`, and `Idempotency-Key: <prefix>-<delivery>-<line>`.
`<prefix>` is 32 hex digits of HMAC-SHA256 keyed by the deployment id over the target URL: it scopes the key to one
deployment and one destination. `<delivery>` is core's ID for the line set in 16 hex digits, and `<line>` is the
record's index in that set. A delivery before the deployment is stamped returns F_BUSY with Retry-After 1 s
and sends nothing. A 2xx is the receiver's receipt (custody ACCEPTED, the default). `ACK{accepted}` counts the
consumed prefix, including permanent drops and empty records.

- A 408, 425, 429 or 5xx answer, or a transport failure, stops the batch at that line. With no records consumed,
  the sink reports the failure and any facts. For a retryable HTTP status, those facts include the status
  and a valid `Retry-After` value. The sink reads delta-seconds only, as ASCII digits that fit in an unsigned
  64-bit integer, with optional surrounding spaces or tabs. Core applies its retry policy and keeps the
  delivery ID when it resends the whole set.
- After consuming any records, the sink reports only the prefix count on a stop. Core uses its own backoff and
  assigns a fresh delivery ID to the remaining records. Both a whole-set retry and a suffix delivery increment
  `attempt`.
- Any other non-2xx answer drops that one line and warns BUSBAR-busbar-export-webhook-7071.
- A target the host refuses (egress policy or transport judgement) returns REFUSED with
  BUSBAR-busbar-export-webhook-7070 when the prefix is empty. Fix `url` and reload.

Diagnostics are documented in [docs/diagnostics.json](docs/diagnostics.json).

## Config

Configured under the `request-log-webhook` module name (`export.<name>.module: request-log-webhook`), with these
settings (unknown keys are refused):

| key | default | meaning |
|---|---|---|
| `url` | required | The webhook target, `https://` (or `http://`, which core's transport judgement decides on). May be a secret reference (`{env:}`, `{file:}`, `{module:}`); the plugin always sees the plain string. |
| `auth_header` | none | `{ name, value }`: one header sent on every delivery; `value` is a secret reference. The name must be an HTTP token other than a framing or connection field. |

The delivery timeout and the in-flight bound are core's `limits` (`timeout_ms`, `max_inflight`), written beside
`module`, not in these settings.

Security notes:

- The sink removes URL userinfo from the destination. It percent-decodes the username and password for Basic
  authorization. A username outside UTF-8 omits the Basic header. A password outside UTF-8 becomes empty.
- A URL with credentials must use the conventional `https://` or `http://` authority spelling. An `@` after
  the authority is refused. Percent-encode reserved delimiters in credentials.
- URL fragments are removed from the destination used for FETCH and the idempotency key. Existing settings
  with a fragment get a new key prefix while posting to the same path and query.
- Current settings refuse an `auth_header` with an invalid name or value or a framing or connection field
  name (`content-length`, `transfer-encoding`, `host`, `connection`, `te`, `upgrade`, `trailer`,
  `keep-alive`, `proxy-connection`). Current and older settings both refuse `auth_header` names that
  duplicate a plugin-generated header, regardless of case. This covers `Content-Type`, `Idempotency-Key` and
  `Authorization` when the URL produces a Basic header. A refusal names the field and omits its value.
- Log lines name the target by scheme, a masked userinfo marker (`***@`), host and port, with a path shown as
  `/***` and a query as `?***`.

## Older settings (`open` is the migration)

`open` converts an older bag on every load path and answers the canonical one: `delivery_timeout_secs` becomes
`limits.timeout_ms` and `max_inflight_deliveries` becomes `limits.max_inflight` (a `0` was effectively `1`); the
`[name, value]` header pair becomes `{ name, value }`; a 1.x literal header value is handed to core to lift into a
secret file; an `auth_header` 1.5.5 left out (an unbuildable one in a 1.x bag) is left out. A current bag converts
to nothing and writes nothing.

## Build

CI builds the cdylib in a release `--lib` step with no dev units; it exports one symbol, `busbar_plugin`
(`export!`).

## Tests

CI runs `cargo test --workspace --locked`. The tests run through the SDK's safe test host
(`busbar-plugin-test`): the export suite, `migrate` and C-ERRORS. The repo has no `unsafe`.

## License

Apache-2.0. See [LICENSE](LICENSE).
