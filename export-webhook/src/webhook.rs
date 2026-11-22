// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance: `open` (with its own conversion), `check`, `describe` and `deliver`.

use busbar_plugin_abi::export::{self, Export};
use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::{level, Hash, Host, HostExt};
use busbar_plugin_abi::need::need::{self as step, Fetch};
use busbar_plugin_abi::need::{egress, ChainBytes, SecretHandle, TrustHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{Full, Out, Reply, Writer as _};
use busbar_plugin_abi::secure::SecureVec;
use std::fmt::Write as _;

use crate::config::{self, Header, Parsed, Value};
use crate::migrate::{self, Settled};
use crate::post::{self, Verdict};
use crate::target::{self, Target};

/// The settings schema: every shape `check` accepts (current, and 1.x's limits keys and header pair).
const SCHEMA: &str = include_str!("../settings.schema.json");

/// D287: the counter family this sink owns on core's recorder (D_METRIC_FAMILY), so core keeps no catalogue row for
/// it: deliveries core sheds because this sink's bounded delivery pool was saturated. The help is the kernel row's,
/// byte for byte.
const LOGS_DROPPED: export::FamilyRec = export::FamilyRec {
    kind: export::FAMILY_COUNTER,
    _r: 0,
};
const LOGS_DROPPED_NAME: &str = "busbar_webhook_logs_dropped_total";
const LOGS_DROPPED_HELP: &str =
    "Request-log webhook deliveries shed because the bounded delivery pool was saturated";

/// Where the header's value comes from on each delivery.
enum Source {
    /// The operator's secret reference: fetched per delivery, never held.
    Handle(SecretHandle),
    /// A 1.x literal (an unstamped boot, until core lifts it).
    Literal(SecureVec),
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
    settled: Settled,
    /// The `Idempotency-Key` prefix, once the deployment id is readable.
    prefix: std::sync::OnceLock<[u8; 16]>,
}

/// A refusal of the settings: the field is named, the value never.
fn config_refused(words: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, words)
}

/// What `open` and `check` both read from a bag: the settings, the target and 1.x's limits for core.
fn read(config: &[u8]) -> Result<(Parsed, Target, Option<String>), Fail> {
    let parsed = config::parse(config).map_err(config_refused)?;
    let target = target::parse(&parsed.url).map_err(config_refused)?;
    let limits = migrate::limits(&parsed).map_err(config_refused)?;
    Ok((parsed, target, limits))
}

impl Open for Webhook {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let (parsed, target, limits) = config.with(read)?;
        if parsed.max_inflight == Some(0) {
            h.log(
                level::INFO,
                "changed settings.max_inflight_deliveries: 0 -> 1 (the historical effective per-instance limit)",
            );
        }
        let mut header = parsed.header;
        let mut dropped = false;
        if let Some(hd) = &header {
            let value = match &hd.value {
                Value::Secret(s) => Some(step::secret(SecretHandle(s.n)).await?),
                Value::Literal(_) => None,
            };
            if let Some(why) = config::unbuildable(hd, value.as_deref()) {
                if !parsed.older {
                    return Err(config_refused(why));
                }
                // 1.5.5 left such a header out and POSTed the line without it; the older bag keeps that.
                h.log(level::WARN, "removed settings.auth_header: it cannot be sent as an HTTP header (see the sink's README)");
                header = None;
                dropped = true;
            }
        }
        let lift = matches!(header.as_ref().map(|hd| &hd.value), Some(Value::Literal(_)));
        let settled = Settled {
            config: (parsed.older || dropped || lift)
                .then(|| config::canonical(&parsed.url, header.as_ref())),
            limits,
            lift,
        };
        Ok(Webhook {
            target,
            auth: header.map(auth_of),
            settled,
            prefix: std::sync::OnceLock::new(),
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        self.settled.write(w)
    }

    /// DRY_RUN: the shapes `open` accepts, judged without a Need (a secret's bytes are not read), and the one
    /// endpoint every delivery will FETCH.
    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let (parsed, target, _) = read(config)?;
        let unbuildable = parsed
            .header
            .as_ref()
            .and_then(|hd| config::unbuildable(hd, None));
        match unbuildable {
            Some(why) if !parsed.older => Err(config_refused(why)),
            _ => {
                ends.fetch(&target.url, egress::OPEN_WEB);
                Ok(())
            }
        }
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(export::M_DELIVER)
            .schema(SCHEMA)
            .ref_path("/url")
            .secret_path("/auth_header/value")
            .secret_path("/auth_header/1")
            .errors(post::ERRORS)
            .item(export::tag::D_STREAMS, &[export::STREAM_LOGS as u8])
            .item_pod_nested(export::tag::D_METRIC_FAMILY, &LOGS_DROPPED, |n| {
                n.put_text(export::tag::M_NAME, LOGS_DROPPED_NAME)?;
                n.put_text(export::tag::M_HELP, LOGS_DROPPED_HELP)
            });
    }
}

impl Webhook {
    /// The instance's `Idempotency-Key` prefix, derived on the first delivery that reads the
    /// deployment id and kept for the instance (DES-347 r3 §2, PM amendment B).
    fn prefix(&self, h: &'static Host) -> Result<[u8; 16], Fail> {
        if let Some(prefix) = self.prefix.get() {
            return Ok(*prefix);
        }
        let prefix = post::prefix_for(
            h.deployment_id().map(|id| id.0),
            |key, data| {
                h.hmac(Hash::Sha256, key, data)
                    .ok()
                    .map(|mac| mac.as_slice().to_vec())
            },
            &self.target.url,
        )?;
        Ok(*self.prefix.get_or_init(|| prefix))
    }
}

fn auth_of(mut h: Header) -> Auth {
    h.name.make_ascii_lowercase();
    Auth {
        name: h.name,
        source: match h.value {
            Value::Secret(s) => Source::Handle(SecretHandle(s.n)),
            Value::Literal(l) => Source::Literal(SecureVec::from(l.into_bytes())),
        },
    }
}

impl Export for Webhook {
    /// Each line of the batch POSTed in order as the compact JSON it is, `Idempotency-Key: <prefix>-<delivery>-<i>` on every
    /// one; `ACK{accepted}` for the prefix the receiver took. No own retry, no CUSTODY (a 2xx is ACCEPTED).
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
        let mut key = post::key_stem(&self.prefix(h)?, delivery);
        let stem = key.len();
        let fetched;
        let auth = match &self.auth {
            Some(Auth { name, source }) => Some((
                name.as_str(),
                match source {
                    Source::Handle(handle) => {
                        fetched = step::secret(*handle).await?;
                        fetched.as_slice()
                    }
                    Source::Literal(text) => text.as_slice(),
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
        let (mut accepted, mut stop, mut at) = (0u64, None, 0usize);
        for i in 0u64.. {
            // The batch is the host's and is read in place. A `ChainBytes` read cannot outlive its closure, so the
            // one line a POST's await needs is copied into custody here and wiped when that POST is answered.
            let Some((line, next)) = batch.with(|bytes| {
                post::line_at(bytes, at)
                    .map(|line| line.map(|(body, next)| (SecureVec::from(body), next)))
            })?
            else {
                break;
            };
            at = next;
            if line.is_empty() {
                // An empty record holds nothing to POST; it still counts, so `accepted` stays a prefix of records.
                accepted += 1;
                continue;
            }
            key.truncate(stem);
            let _ = write!(key, "{i}");
            let mut headers = fixed;
            headers[stated] = ("idempotency-key", key.as_bytes());
            let request = Fetch {
                method: "POST",
                url: &self.target.url,
                headers: &headers[..=stated],
                body: &line,
                max_body: post::RESPONSE_CAP,
                trust: TrustHandle::NONE,
                cert: None,
                egress: egress::OPEN_WEB,
            };
            // Status only (core 3.0): the host discards the receiver's body, whatever its length.
            match step::fetch_status(&request).await {
                Err(e) => {
                    stop = Some(post::step_fail(&self.target.log, e));
                    break;
                }
                Ok(answer) => match post::verdict(answer.status, &answer.headers) {
                    Verdict::Sent => accepted += 1,
                    Verdict::Dropped(status) => {
                        h.log_error(
                            level::WARN,
                            post::NON_2XX,
                            &format!(
                                "request-log webhook {} answered status {status}; this log was dropped",
                                self.target.log
                            ),
                        );
                        accepted += 1;
                    }
                    Verdict::Retry {
                        status,
                        retry_after_s,
                    } => {
                        stop = Some(post::upstream_fail(&self.target.log, status, retry_after_s));
                        break;
                    }
                },
            }
        }
        post::answer(accepted, stop)
    }
}
