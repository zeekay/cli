//! Typed `/v1/zoo` adapter over the shared binary ZAP v2 stream client
//! ([`crate::zap_stream`]). Zero duplicated wire framing.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Error;
pub use crate::zap_stream::{
    decode_event_push, decode_length_prefixed_envelopes, decode_subscribe_ack, decode_zap_response,
    encode_ack_payload, encode_event_push, encode_length_prefixed_envelopes,
    encode_subscribe_payload, encode_unsubscribe_payload, encode_zap_request, encode_zap_response,
    scoped_topic, ws_url_for, zap_url_for, ZapEvent, ZapEventPush, ZapResponse, ZapStream,
    ZapSubscribeAck, CANONICAL_WS_PATH, CANONICAL_ZAP_PATH, METHOD_ACK, METHOD_AUTH,
    METHOD_EVENT_PUSH, METHOD_PING, METHOD_SUBSCRIBE, METHOD_UNSUBSCRIBE, TOPIC_ZOO_PRIVATE,
    TOPIC_ZOO_PUBLIC, ZAP_CODEC_V1, ZAP_CONTENT_TYPE, ZAP_FRAME_ROUTER, ZAP_MAGIC, ZAP_VERSION,
};
use crate::zoo_types::{ZooStreamQuery, ZooZapEvent};

impl<'a> ZapEventPush<'a> {
    /// Convert raw binary EventPush bytes into a typed [`ZooZapEvent`].
    pub fn to_zoo_event(&self) -> ZooZapEvent {
        let raw_payload = String::from_utf8_lossy(self.payload).into_owned();
        let parsed: Value = serde_json::from_slice(self.payload)
            .unwrap_or_else(|_| Value::String(raw_payload.clone()));
        let event = parsed["event"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("message")
            .to_string();
        let org = parsed["org"].as_str().unwrap_or_default().to_string();
        let family = parsed["family"].as_str().unwrap_or_default().to_string();
        let species = parsed["species"].as_str().unwrap_or_default().to_string();
        let generation = parsed["generation"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let visibility = parsed["visibility"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let timestamp = parsed["timestamp"].as_str().unwrap_or_default().to_string();
        let data = match parsed.get("data") {
            Some(v) => v.clone(),
            None => parsed,
        };
        ZooZapEvent {
            seq: self.seq,
            sub_id: self.sub_id,
            topic: self.topic.to_string(),
            event,
            org,
            family,
            species,
            generation,
            visibility,
            timestamp,
            data,
            raw_payload,
        }
    }
}

/// Result of a one-shot `POST /v1/zap` `0x0010` Subscribe replay call for Zoo.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ZooZapReplay {
    pub sub_id: u32,
    pub latest_seq: u64,
    pub cursor_seq: u64,
    pub topic: String,
    pub events: Vec<ZooZapEvent>,
}

/// Canonical Zoo ZAP pubsub subject for an org & visibility selector.
///
/// - Public (`!include_private`): `t-<org>-zoo.public` (or `zoo.public` when `org` is empty)
/// - Private (`include_private`): `t-<org>-zoo.private` (or `zoo.private` when `org` is empty)
pub fn zoo_subject(org: Option<&str>, include_private: bool) -> String {
    let base_topic = if include_private {
        TOPIC_ZOO_PRIVATE
    } else {
        TOPIC_ZOO_PUBLIC
    };
    scoped_topic(org, base_topic)
}

/// One-shot binary `POST /v1/zap` `0x0010` Subscribe replay for Zoo cursor catch-up.
pub async fn subscribe_zap_replay(
    base: &str,
    token: Option<&str>,
    org: Option<&str>,
    query: &ZooStreamQuery,
    timeout: Duration,
) -> Result<ZooZapReplay, Error> {
    let topic = zoo_subject(org, query.include_private);
    let replay =
        crate::zap_stream::subscribe_replay(base, token, org, &topic, query.cursor, timeout)
            .await?;
    let events = replay
        .events
        .iter()
        .map(|ev| ev.as_push().to_zoo_event())
        .filter(|ev| ev.matches_query(query))
        .collect();
    Ok(ZooZapReplay {
        sub_id: replay.sub_id,
        latest_seq: replay.latest_seq,
        cursor_seq: replay.cursor_seq,
        topic: replay.topic,
        events,
    })
}

/// Full-duplex binary WebSocket ZAP v2 Zoo event stream over `GET /v1/ws`.
pub struct ZooZapStream {
    inner: ZapStream,
    query: ZooStreamQuery,
}

impl ZooZapStream {
    /// Open a binary WebSocket to `/v1/ws`, send `0x0010` Subscribe, and await
    /// the server's Subscribe acknowledgement before returning.
    pub async fn connect(
        base: &str,
        token: Option<&str>,
        org: Option<&str>,
        query: ZooStreamQuery,
        connect_timeout: Duration,
    ) -> Result<Self, Error> {
        let topic = zoo_subject(org, query.include_private);
        let inner =
            ZapStream::connect(base, token, org, &topic, query.cursor, connect_timeout).await?;
        Ok(Self { inner, query })
    }

    pub fn topic(&self) -> &str {
        self.inner.topic()
    }

    pub fn sub_id(&self) -> u32 {
        self.inner.sub_id()
    }

    pub fn latest_seq(&self) -> u64 {
        self.inner.latest_seq()
    }

    /// Highest durable bus sequence number seen on this stream.
    pub fn last_seq(&self) -> u64 {
        self.inner.last_seq()
    }

    /// Receive the next matching `0x0013` EventPush from `/v1/ws`, updating the
    /// durable `seq` cursor and sending a binary `0x0012` Ack frame for each event.
    pub async fn next_event(&mut self) -> Result<Option<ZooZapEvent>, Error> {
        while let Some(raw) = self.inner.next_event().await? {
            let ev = raw.as_push().to_zoo_event();
            if ev.matches_query(&self.query) {
                return Ok(Some(ev));
            }
        }
        Ok(None)
    }

    /// Best-effort `0x0011` Unsubscribe and WebSocket close handshake.
    pub async fn close(&mut self) -> Result<(), Error> {
        self.inner.close().await
    }
}

#[cfg(test)]
#[path = "zoo_zap_tests.rs"]
mod tests;
