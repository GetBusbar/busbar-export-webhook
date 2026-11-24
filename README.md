<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-export-webhook

First-party signed kind:export plugin cdylib: the request-log WEBHOOK sink (module: request-log-webhook), packaged as a droppable busbar plugin. Drop the signed tarball into plugins/ and name it from an export.<name>.module: request-log-webhook block.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `export` | `request-log-webhook` | `busbar-export-webhook-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-export-webhook` is a `kind: export` busbar plugin on the MIN-3 interface (`busbar-plugin-abi`). It POSTs
each nonempty request-log line (the `logs` stream) as compact JSON to the operator's URL through the host's FETCH step. The plugin never dials, retries, times a request or bounds its own concurrency: busbar's core owns the
batching, the delivery's identity, the retry schedule and breaker, the per-delivery timeout and the in-flight bound
(`limits`), the egress and TLS judgement of the target, and the secret's custody.

For each line the plugin sends `content-type: application/json`, the URL's userinfo as `Authorization: Basic`
(a userinfo never rides in the URL), the optional `auth_header`, and `Idempotency-Key: <prefix>-<delivery>-<line>`.
The 32-digit hex `<prefix>` comes from HMAC-SHA256 over the HTTP target URL without userinfo or fragment, keyed by
the deployment id. This scopes the key to one deployment and one destination. `<delivery>` is the 16-digit hex
delivery id supplied by core. `<line>` is the zero-based record index within the batch passed to that call.
Until the deployment is stamped (during boot, and under `--check-config`) the sink answers busy with Retry-After 1 s and sends nothing. It answers
`ACK{accepted}` for the consumed prefix. A 2xx is the receiver's receipt (custody ACCEPTED, the default).
The prefix also counts permanent drops and empty records. Empty records produce no POST.

- A 408, 425, 429 or 5xx answer, or a transport failure, stops the batch at that line. Core resends the rest under
  its retry policy. If the first record fails, the plugin passes a decimal
  `Retry-After` value in seconds to core. HTTP dates are ignored. After partial acceptance the ACK reports only
  the accepted count.
- Any other non-2xx answer drops that one line and warns BUSBAR-busbar-export-webhook-7071.
- A target the host refuses (egress policy or transport judgement) fails the delivery REFUSED, code
  BUSBAR-busbar-export-webhook-7070; the operator fixes `url` and reloads.

Diagnostics are documented in [docs/diagnostics.json](docs/diagnostics.json).

## Config

Configured under the `request-log-webhook` module name (`export.<name>.module: request-log-webhook`), with these
settings (unknown keys are refused):

| key | default | meaning |
|---|---|---|
| `url` | required | The webhook target, `https://` (or `http://`, which core's transport judgement decides on). May be a secret reference (`{env:}`, `{file:}`, `{module:}`); the plugin always sees the plain string. |
| `auth_header` | none | `{ name, value }`: one header sent on every delivery; `value` is a secret reference. The name must be an HTTP token. Framing fields, connection fields, `Content-Type` and `Idempotency-Key` are reserved. A URL that supplies Basic authorization also reserves `Authorization`. |

The delivery timeout and the in-flight bound are core's `limits` (`timeout_ms`, `max_inflight`), written beside
`module`, not in these settings.

Security notes:

- A `user:pass@` in the url is not sent in the url: it becomes an `Authorization: Basic` header.
- An ambiguous url is refused: an `@` after the host (a credential holding an unescaped `/`, `?` or `#`) would be
  read as the host. Percent-encode the credential.
- An `auth_header` that cannot be sent (an invalid name, value or duplicate generated field) is refused, as is one named
  for a framing or connection field (`content-length`, `transfer-encoding`, `host`, `connection`, `te`, `upgrade`, `trailer`,
  `keep-alive`, `proxy-connection`). A refusal names the field, never the value.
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
