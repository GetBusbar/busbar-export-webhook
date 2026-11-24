// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance: `open` (with its own conversion), `check`, `describe` and `deliver`.

use busbar_plugin_abi::export::{self, Export};
use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::{level, Hash, Host, HostExt};
use busbar_plugin_abi::need::need::{self as step, Fetch};
use busbar_plugin_abi::need::{egress, ChainBytes, SecretHandle, TrustHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{Full, Out, Reply};
use busbar_plugin_abi::secure::SecureVec;

use crate::config::{self, Header, Parsed, Value};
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
    prefix: std::sync::OnceLock<post::HexPrefix>,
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
        if let Some(hd) = &header {
            let has_basic = target.basic.is_some();
            let mut reason = config::unbuildable(hd, has_basic);
            if reason.is_none() {
                if let Value::Secret(s) = &hd.value {
                    let value = step::secret(SecretHandle(s.n)).await?;
                    reason = config::invalid_value(&value);
                }
            }
            if let Some(why) = reason {
                if !parsed.older {
                    return Err(config_refused(why));
                }
                // The legacy migration removes an unusable header and preserves delivery.
                h.log(level::WARN, "removed settings.auth_header: it cannot be sent as an HTTP header (see the sink's README)");
                header = None;
            }
        }
        let lift = matches!(header.as_ref().map(|hd| &hd.value), Some(Value::Literal(_)));
        let settled = Settled {
            config: parsed
                .older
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
            .and_then(|hd| config::unbuildable(hd, target.basic.is_some()));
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
            .item(export::tag::D_STREAMS, &[export::STREAM_LOGS as u8]);
    }
}

impl Webhook {
    /// The instance's `Idempotency-Key` prefix, derived on the first delivery that reads the
    /// deployment id and kept for the instance (DES-347 r3 §2, PM amendment B).
    fn prefix(&self, h: &'static Host) -> Result<&post::HexPrefix, Fail> {
        if let Some(prefix) = self.prefix.get() {
            return Ok(prefix);
        }
        let prefix = post::prefix_for(
            h.deployment_id().map(|id| id.0),
            |key, data| {
                h.hmac(Hash::Sha256, key, data)
                    .ok()
                    .and_then(|mac| post::mac_prefix(mac.as_slice()))
            },
            &self.target.url,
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
        let mut key = post::DeliveryKey::new(self.prefix(h)?, delivery);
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
            self.target
                .basic
                .as_deref()
                .map(|v| (config::AUTHORIZATION, v)),
            Some((config::CONTENT_TYPE, &b"application/json"[..])),
            auth,
        ]
        .into_iter()
        .flatten()
        {
            fixed[stated] = field;
            stated += 1;
        }
        batch.with(|bytes| post::check(bytes, lines))?;
        let mut at = 0;
        let mut line = SecureVec::new();
        for i in 0..lines {
            // A ChainBytes borrow ends with its closure. Hold just this POST's body across the await.
            let Some(next) = batch.with(|bytes| post::copy_line(bytes, at, &mut line))? else {
                return post::ack(i);
            };
            at = next;
            if line.is_empty() {
                // An empty record holds nothing to POST; it still counts, so `accepted` stays a prefix of records.
                continue;
            }
            let mut headers = fixed;
            headers[stated] = (config::IDEMPOTENCY_KEY, key.line(i));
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
            let answer = step::fetch_status(&request).await;
            line.clear();
            match answer {
                Err(e) => {
                    return post::stopped(i, || post::step_fail(&self.target.log, e));
                }
                Ok(answer) => match post::verdict(answer.status) {
                    Verdict::Sent => (),
                    Verdict::Dropped => {
                        let status = answer.status;
                        h.log_error(
                            level::WARN,
                            post::NON_2XX,
                            &format!(
                                "request-log webhook {} answered status {status}; this log was dropped",
                                self.target.log
                            ),
                        );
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
