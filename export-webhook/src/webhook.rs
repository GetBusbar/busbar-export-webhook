// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance: `open` (with its own conversion), `check`, `describe` and `deliver`.

use busbar_plugin_sdk::host::{level, Digest, Hash, HostExt};
use busbar_plugin_sdk::typed::export::{Batch, Delivery, Export, ExportDescribe, Receipt, Stream};
use busbar_plugin_sdk::typed::{
    egress, endpoint_purpose, failed, refused, Ctx, Describe, Endpoints, Fail, Fetch, FetchHead,
    Full, NeedErr, Plugin, SecretHandle, SecureVec, Settled as Out, TrustHandle,
};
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
    /// What `open` read, for `opened` (which holds the open-time NEED) to convert.
    stash: Option<(Parsed, Option<String>)>,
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
    match error {
        NeedErr::Denied | NeedErr::Absent | NeedErr::Taken => {
            Fail::refused_because(fail.code(), text)
        }
        _ => Fail::failed_because(fail.code(), text),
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

impl Plugin for Webhook {
    const SCHEMA: &'static str = SCHEMA;

    /// The settings read; the conversion and the header's secret (a NEED) are `opened`'s, in the same open.
    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let (parsed, target, limits) = read(settings)?;
        Ok(Webhook {
            target,
            auth: None,
            settled: Mutex::new(None),
            prefix: std::sync::OnceLock::new(),
            stash: Some((parsed, limits)),
        })
    }

    async fn opened(mut self, cx: Ctx<'static>) -> Result<Self, Fail> {
        let Some((parsed, limits)) = self.stash.take() else {
            return Ok(self);
        };
        let h = cx.services();
        let header = if let Some(header) = parsed.header {
            let unbuildable = match config::unbuildable(&header) {
                Some(why) => Some(why),
                None => match &header.value {
                    Value::Secret(s) => {
                        let value = cx.need(SecretHandle(s.n)).await.map_err(auth_lookup_fail)?;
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
        self.auth = header.map(auth_of);
        *self
            .settled
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner) = Some(settled);
        Ok(self)
    }

    fn settled(&self, out: &mut Out<'_, '_>) -> Result<(), Full> {
        let settled = self
            .settled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        settled.map_or(Ok(()), |settled| settled.write(out))
    }

    /// DRY_RUN: validate the plugin's settings shape without a Need and declare the endpoint that
    /// delivery will FETCH. Core decides which migration records it accepts.
    fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let (parsed, target, _) = read(settings)?;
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
        d.ref_path("/url")
            .endpoint_path(endpoint_purpose::FETCH, "/url")
            .secret_path("/auth_header/value")
            .secret_path("/auth_header/1")
            .errors(post::ERRORS)
            .streams(&[Stream::LOGS]);
    }
}

impl Webhook {
    /// The instance's `Idempotency-Key` prefix, derived on the first delivery that reads the
    /// deployment id and kept for the instance (DES-347 r3 §2, PM amendment B).
    fn prefix(&self, cx: Ctx<'static>) -> Result<&[u8; 32], Fail> {
        if let Some(prefix) = self.prefix.get() {
            return Ok(prefix);
        }
        let h = cx.services();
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
    const DELIVERS: bool = true;

    /// Each line of the batch POSTed in order as the compact JSON it is, `Idempotency-Key: <prefix>-<delivery>-<i>` on every
    /// one. `ACK{accepted}` counts the consumed prefix (delivered and empty records); a permanent refusal stops the
    /// batch and, as the first record, is answered REFUSED (BUSBAR-7071), never acknowledged.
    async fn deliver(
        &self,
        cx: Ctx<'static>,
        delivery: Delivery,
        batch: Batch,
        out: &mut Receipt,
    ) -> Result<(), Fail> {
        let accepted = self.post_lines(cx, delivery, batch).await?;
        Ok(out.ack(accepted)?)
    }
}

impl Webhook {
    /// POST the batch's lines; how many records were consumed.
    async fn post_lines(
        &self,
        cx: Ctx<'static>,
        delivery: Delivery,
        batch: Batch,
    ) -> Result<u64, Fail> {
        if delivery.stream != Stream::LOGS {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "this sink carries only the logs stream",
            ));
        }
        let lines = batch.lines();
        let mut key = post::DeliveryKey::new(self.prefix(cx)?, delivery.id);
        let fetched;
        let auth = match &self.auth {
            Some(Auth { name, source }) => Some((
                name.as_str(),
                match source {
                    Source::Handle(handle) => {
                        fetched = cx.need(*handle).await.map_err(auth_lookup_fail)?;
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
        batch.read(|all| post::check(all, lines))?;
        let url = self.target.url.as_str();
        let mut at = 0usize;
        let mut body = SecureVec::new();
        // At the top of each pass `i` records are consumed, so `i` is the ACK's prefix.
        for i in 0u32.. {
            // A batch read ends with the closure. Keep the current line in custody across the POST,
            // and reuse the wiped buffer for subsequent lines.
            let next = batch.read(|all| {
                let mut rest = all.starting_at(at);
                match rest.next() {
                    None => Ok(None),
                    Some(Err(bad)) => Err(post::bad_line(bad)),
                    Some(Ok(line)) => {
                        body.extend(line).map_err(|_| {
                            Fail::failed_because(
                                failed::F_INTERNAL,
                                "the request-log webhook could not buffer the request body",
                            )
                        })?;
                        Ok(Some(rest.offset()))
                    }
                }
            });
            at = match next {
                Ok(Some(next)) => next,
                Ok(None) => return Ok(u64::from(i)),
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
            let answer = cx.need(FetchHead(&request)).await;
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
                            cx.services().log_error(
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
        Ok(u64::from(lines))
    }
}
