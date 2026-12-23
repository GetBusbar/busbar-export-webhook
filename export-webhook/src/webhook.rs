// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::host::{level, Digest, Hash, HostExt};
use busbar_plugin_sdk::typed::export::{Batch, Delivery, Export, ExportDescribe, Receipt, Stream};
use busbar_plugin_sdk::typed::{
    egress, endpoint_purpose, failed, refused, Ctx, Describe, Endpoints, Fail, Fetch, FetchHead,
    Full, Plugin, SecretHandle, SecureVec, Settled as Out, TrustHandle,
};
use std::sync::{Mutex, PoisonError};

use crate::config::{self, Header, Parsed, SecretText, Value};
use crate::migrate::{self, Settled};
use crate::post::{self, Verdict};
use crate::target::{self, Target};

const SCHEMA: &str = include_str!("../settings.schema.json");

enum Source {
    /// Resolved per delivery via `NEED`, never cached.
    Handle(SecretHandle),
    /// Legacy 1.x literal awaiting host lift.
    Literal(SecretText),
}

struct Auth {
    /// Lower-cased HTTP header name.
    name: String,
    source: Source,
}

/// Opened `request-log-webhook` export plugin instance.
pub struct Webhook {
    target: Target,
    auth: Option<Auth>,
    settled: Mutex<Option<Settled>>,
    /// Deferred from `open` to `opened`, where the open-time secret `NEED` can run.
    stash: Option<(Parsed, Option<String>)>,
}

fn config_refused(words: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, words)
}

pub(super) use crate::cold::auth_lookup_fail;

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

    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let (parsed, target, limits) = read(settings)?;
        Ok(Webhook {
            target,
            auth: None,
            settled: Mutex::new(None),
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
                        let value = cx
                            .need(SecretHandle(u32::from(s.n.get())))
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
                    // Legacy 1.x configs drop unbuildable headers with a warning instead of failing open.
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
        let mut guard = self.settled.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(settled) = guard.as_ref() {
            settled.write(out)?;
            *guard = None;
        }
        Ok(())
    }

    /// Dry-run validation without `NEED`; declares the `FETCH` endpoint.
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

/// HMAC-SHA256 through the host, cut to its first 16 bytes.
fn mac(cx: Ctx<'static>, key: &[u8], parts: &[&[u8]]) -> Option<[u8; 16]> {
    let mut mac = Digest::empty();
    cx.services()
        .hmac_parts_into(Hash::Sha256, key, parts, &mut mac)
        .ok()?;
    mac.as_slice().first_chunk::<16>().copied()
}

/// Answers for a delivery that stopped at `line`, logging the cause first: a partial ACK carries none, and core keeps
/// only the status of a failed answer.
fn stopped(cx: Ctx<'static>, line: u32, fail: Fail) -> Result<u64, Fail> {
    cx.services().log_error(
        level::WARN,
        fail.error(),
        &crate::cold::stop_text(&fail, line),
    );
    post::stopped(line, fail)
}

fn auth_of(mut h: Header) -> Auth {
    h.name.make_ascii_lowercase();
    Auth {
        name: h.name,
        source: match h.value {
            Value::Secret(s) => Source::Handle(SecretHandle(u32::from(s.n.get()))),
            Value::Literal(text) => Source::Literal(text),
        },
    }
}

impl Export for Webhook {
    const DELIVERS: bool = true;

    async fn deliver(
        &self,
        cx: Ctx<'static>,
        delivery: Delivery,
        batch: Batch,
        out: &mut Receipt,
    ) -> Result<(), Fail> {
        let accepted = self.post_lines(cx, &delivery, batch).await?;
        Ok(out.ack(accepted)?)
    }
}

impl Webhook {
    /// Takes owned `Batch` (`!Sync`) so the `deliver` future stays `Send` across awaits.
    async fn post_lines(
        &self,
        cx: Ctx<'static>,
        delivery: &Delivery,
        batch: Batch,
    ) -> Result<u64, Fail> {
        if delivery.stream != Stream::LOGS {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "this sink carries only the logs stream",
            ));
        }
        let deployment = post::stamped(cx.services().deployment_id().map(|id| id.0))?;
        let mut key = post::DeliveryKey::new(deployment, delivery.id);
        let lines = batch.lines();
        batch.read(|all| post::check(all, lines))?;
        if lines == 0 {
            return Ok(0);
        }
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
        let mut fixed = [("", &b""[..]); 4];
        let mut stated = 0;
        for field in [
            self.target
                .basic
                .as_deref()
                .map(|v| (config::HDR_AUTHORIZATION, v)),
            Some((config::HDR_CONTENT_TYPE, &b"application/json"[..])),
            auth,
        ]
        .into_iter()
        .flatten()
        {
            fixed[stated] = field;
            stated += 1;
        }
        let url = self.target.url.as_str();
        let mut at = 0usize;
        let mut body = SecureVec::new();
        for i in 0..lines {
            // Copy each line into wiping custody across the POST and reuse the buffer.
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
                Err(fail) => return stopped(cx, i, fail),
            };
            if body.is_empty() {
                // Empty records are skipped without posting but still advance the ACK prefix.
                continue;
            }
            let idempotency = match key.line(|key, parts| mac(cx, key, parts), url, i, &body) {
                Ok(text) => text,
                Err(fail) => return stopped(cx, i, fail),
            };
            let mut headers = fixed;
            headers[stated] = (config::HDR_IDEMPOTENCY_KEY, idempotency);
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
            let answer = cx.need(FetchHead(&request)).await;
            body.clear();
            match answer {
                Err(e) => return stopped(cx, i, post::step_fail(&self.target.log, e)),
                Ok(answer) => match post::verdict(answer.status) {
                    Verdict::Sent => (),
                    // Permanent refusals never advance the ACK prefix.
                    Verdict::Refused => {
                        let status = answer.status;
                        cx.services().log_error(
                            level::WARN,
                            post::NON_2XX,
                            &crate::cold::refused_text(&self.target.log, status, i),
                        );
                        return post::stopped(i, post::refused_fail(&self.target.log, status));
                    }
                    Verdict::Retry => {
                        let fail =
                            post::upstream_fail(&self.target.log, answer.status, &answer.headers);
                        return stopped(cx, i, fail);
                    }
                },
            }
        }
        Ok(u64::from(lines))
    }
}
