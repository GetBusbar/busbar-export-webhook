// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance: `open` (with its own conversion), `check`, `describe` and `deliver`.

use busbar_plugin_abi::export::{self, Export};
use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{level, Digest, Hash, Host, HostExt};
use busbar_plugin_abi::need::need::{self as step, Fetch, NeedErr};
use busbar_plugin_abi::need::{egress, ChainBytes, SecretHandle, TrustHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{Full, Out, Reply};
use busbar_plugin_abi::secure::SecureVec;
use busbar_plugin_abi::types::Status;
use std::sync::{Mutex, PoisonError};

use crate::config::{self, Header, Parsed, SecretText, Value};
use crate::migrate::{self, Settled};
use crate::post::{self, Verdict};
use crate::target::{self, Target};

/// The settings schema: every shape `check` accepts (current, and 1.x's limits keys and header pair).
const SCHEMA: &str = include_str!("../settings.schema.json");

/// Where the header's value comes from on each delivery.
enum Source {
    /// The operator's secret reference: fetched per delivery, never held.
    Handle(SecretHandle),
    /// A 1.x literal (an unstamped boot, until core lifts it).
    Literal(SecretText),
}

struct Auth {
    /// Lower-cased, as the request's field block is.
    name: String,
    source: Source,
}

/// One opened instance.
pub struct Webhook {
    target: Target,
    auth: Option<Auth>,
    settled: Mutex<Option<Settled>>,
    /// The `Idempotency-Key` prefix, once the deployment id is readable.
    prefix: std::sync::OnceLock<[u8; 32]>,
}

/// A refusal of the settings: the field is named, the value never.
fn config_refused(words: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, words)
}

/// Add the field name to the SDK's classification of a failed secret lookup (at open or on a delivery).
pub(super) fn auth_lookup_fail(error: NeedErr) -> Fail {
    let fail = Fail::from(error);
    let text = format!(
        "could not resolve settings.auth_header.value ({})",
        fail.text()
    );
    if fail.status() == Status::REFUSED {
        Fail::refused_because(fail.code(), text)
    } else {
        Fail::failed_because(fail.code(), text)
    }
}

/// What `open` and `check` both read from a bag: the settings, the target and 1.x's limits for core.
fn read(config: &[u8]) -> Result<(Parsed, Target, Option<String>), Fail> {
    let parsed = config::parse(config).map_err(config_refused)?;
    let target = target::parse(parsed.url.as_str()).map_err(config_refused)?;
    if let Some(why) = parsed
        .header
        .as_ref()
        .and_then(|header| config::reserved_name(&header.name, target.basic.is_some()))
    {
        return Err(config_refused(why));
    }
    let limits = migrate::limits(&parsed).map_err(config_refused)?;
    Ok((parsed, target, limits))
}

impl Open for Webhook {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let (parsed, target, limits) = config.with(read)?;
        let header = if let Some(header) = parsed.header {
            let unbuildable = match config::unbuildable(&header) {
                Some(why) => Some(why),
                None => match &header.value {
                    Value::Secret(s) => {
                        let value = step::secret(SecretHandle(s.n))
                            .await
                            .map_err(auth_lookup_fail)?;
                        (!config::value_builds(&value)).then_some(config::NOT_HTTP)
                    }
                    Value::Literal(_) => None,
                },
            };
            match unbuildable {
                Some(why) if !parsed.omit_unbuildable_header => return Err(config_refused(why)),
                Some(_) => {
                    // 1.5.5 left such a header out and POSTed the line without it.
                    h.log(level::WARN, "removed settings.auth_header: it cannot be sent as an HTTP header (see the sink's README)");
                    None
                }
                None => Some(header),
            }
        } else {
            None
        };
        let lift = matches!(header.as_ref().map(|hd| &hd.value), Some(Value::Literal(_)));
        let settled = Settled {
            config: parsed
                .rewrite
                .then(|| config::canonical(parsed.url.as_str(), header.as_ref()))
                .transpose()
                .map_err(|_| {
                    Fail::failed_because(failed::F_INTERNAL, "could not serialize webhook settings")
                })?,
            limits,
            lift,
        };
        if parsed.max_inflight == Some(0) {
            h.log(
                level::INFO,
                "proposed limits.max_inflight of 1 for legacy settings.max_inflight_deliveries of 0",
            );
        }
        Ok(Webhook {
            target,
            auth: header.map(auth_of),
            settled: Mutex::new(Some(settled)),
            prefix: std::sync::OnceLock::new(),
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let settled = self
            .settled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        settled.map_or(Ok(()), |settled| settled.write(w))
    }

    /// DRY_RUN: validate the plugin's settings shape without a Need and declare the endpoint that
    /// delivery will FETCH. Core decides which migration records it accepts.
    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let (parsed, target, _) = read(config)?;
        let unbuildable = parsed.header.as_ref().and_then(config::unbuildable);
        match unbuildable {
            Some(why) if !parsed.omit_unbuildable_header => Err(config_refused(why)),
            _ => {
                ends.fetch(target.url.as_str(), egress::OPEN_WEB);
                Ok(())
            }
        }
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(export::M_DELIVER)
            .schema(SCHEMA)
            .ref_path("/url")
            .endpoint_path(busbar_plugin_abi::records::endpoint_purpose::FETCH, "/url")
            .secret_path("/auth_header/value")
            .secret_path("/auth_header/1")
            .errors(post::ERRORS)
            .item(export::tag::D_STREAMS, &[export::STREAM_LOGS as u8]);
    }
}

impl Webhook {
    /// The instance's `Idempotency-Key` prefix, derived on the first delivery that reads the
    /// deployment id and kept for the instance (DES-347 r3 §2, PM amendment B).
    fn prefix(&self, h: &'static Host) -> Result<&[u8; 32], Fail> {
        if let Some(prefix) = self.prefix.get() {
            return Ok(prefix);
        }
        let prefix = post::prefix_for(
            h.deployment_id().map(|id| id.0),
            |key, parts| {
                let mut mac = Digest::empty();
                h.hmac_parts_into(Hash::Sha256, key, parts, &mut mac).ok()?;
                mac.as_slice().first_chunk::<16>().copied()
            },
            self.target.url.as_str(),
        )?;
        Ok(self.prefix.get_or_init(|| post::hex_prefix(&prefix)))
    }
}

fn auth_of(mut h: Header) -> Auth {
    h.name.make_ascii_lowercase();
    Auth {
        name: h.name,
        source: match h.value {
            Value::Secret(s) => Source::Handle(SecretHandle(s.n)),
            Value::Literal(text) => Source::Literal(text),
        },
    }
}

impl Export for Webhook {
    /// Each line of the batch POSTed in order as the compact JSON it is, `Idempotency-Key: <prefix>-<delivery>-<i>` on every
    /// one. `ACK{accepted}` counts the consumed prefix (delivered and empty records); a permanent refusal stops the
    /// batch and, as the first record, is answered REFUSED (BUSBAR-7071), never acknowledged.
    async fn deliver(
        &self,
        h: &'static Host,
        stream: u32,
        delivery: u64,
        _attempt: u32,
        lines: u32,
        batch: ChainBytes,
    ) -> Result<Reply, Fail> {
        if stream != export::STREAM_LOGS {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "this sink carries only the logs stream",
            ));
        }
        let mut key = post::DeliveryKey::new(self.prefix(h)?, delivery);
        let fetched;
        let auth = match &self.auth {
            Some(Auth { name, source }) => Some((
                name.as_str(),
                match source {
                    Source::Handle(handle) => {
                        fetched = step::secret(*handle).await.map_err(auth_lookup_fail)?;
                        if !config::value_builds(&fetched) {
                            return Err(config_refused(config::NOT_HTTP));
                        }
                        fetched.as_slice()
                    }
                    Source::Literal(text) => text.as_bytes(),
                },
            )),
            None => None,
        };
        // The fields every line's request states, in the order they go out; the line's own key follows them.
        let mut fixed = [("", &b""[..]); 4];
        let mut stated = 0;
        for field in [
            self.target.basic.as_deref().map(|v| ("authorization", v)),
            Some(("content-type", &b"application/json"[..])),
            auth,
        ]
        .into_iter()
        .flatten()
        {
            fixed[stated] = field;
            stated += 1;
        }
        batch.with(|bytes| post::check(bytes, lines))?;
        let url = self.target.url.as_str();
        let mut at = 0usize;
        let mut body = SecureVec::new();
        // At the top of each pass `i` records are consumed, so `i` is the ACK's prefix.
        for i in 0u32.. {
            // A `ChainBytes` read ends with the closure. Keep the current line in custody across the POST,
            // and reuse the wiped buffer for subsequent lines.
            let next = batch.with(|bytes| {
                let Some((line, next)) = post::line_at(bytes, at)? else {
                    return Ok(None);
                };
                body.extend(line).map_err(|_| {
                    Fail::failed_because(
                        failed::F_INTERNAL,
                        "the request-log webhook could not buffer the request body",
                    )
                })?;
                Ok(Some(next))
            });
            at = match next {
                Ok(Some(next)) => next,
                Ok(None) => return post::ack(i),
                Err(fail) => return post::stopped(i, || fail),
            };
            if body.is_empty() {
                // An empty record holds nothing to POST; it still counts, so the ACK stays a prefix of records.
                continue;
            }
            let mut headers = fixed;
            headers[stated] = ("idempotency-key", key.line(i));
            let request = Fetch {
                method: "POST",
                url,
                headers: &headers[..=stated],
                body: &body,
                max_body: post::RESPONSE_CAP,
                trust: TrustHandle::NONE,
                cert: None,
                egress: egress::OPEN_WEB,
            };
            // Status only (core 3.0): the host returns after the response head.
            let answer = step::fetch_status(&request).await;
            body.clear();
            match answer {
                Err(e) => return post::stopped(i, || post::step_fail(&self.target.log, e)),
                Ok(answer) => match post::verdict(answer.status) {
                    Verdict::Sent => (),
                    // A permanent refusal is not acceptance: the line is never counted as consumed. As the
                    // first record it is refused to core (dropped as `refused`, counted); after a delivered
                    // prefix only that prefix is acknowledged and core offers the rest again.
                    Verdict::Refused => {
                        let status = answer.status;
                        return post::stopped(i, || {
                            h.log_error(
                                level::WARN,
                                post::NON_2XX,
                                &format!(
                                    "request-log webhook {} answered status {status}; this log was dropped",
                                    self.target.log
                                ),
                            );
                            post::refused_fail(&self.target.log, status)
                        });
                    }
                    Verdict::Retry => {
                        return post::stopped(i, || {
                            post::upstream_fail(&self.target.log, answer.status, &answer.headers)
                        });
                    }
                },
            }
        }
        post::ack(lines)
    }
}
