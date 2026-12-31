//! Byte-level ZAP v2 frame codec, binary `POST /v1/zap` replay, and
//! full-duplex `/v1/ws` WebSocket subscription tests.

use super::*;
use crate::zap::router_request_parts;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

#[test]
fn zap_v2_envelope_and_opcodes_exact_bytes() {
    let cap = b"tok-123";
    let payload = encode_subscribe_payload(7, 42, "t-hanzo-zoo.public");
    assert_eq!(payload[0], 1);
    assert_eq!(u32::from_le_bytes(payload[1..5].try_into().unwrap()), 7);
    assert_eq!(u64::from_le_bytes(payload[5..13].try_into().unwrap()), 42);
    assert_eq!(u16::from_le_bytes(payload[13..15].try_into().unwrap()), 18);
    assert_eq!(&payload[15..], b"t-hanzo-zoo.public");

    let req = encode_zap_request(METHOD_SUBSCRIBE, 99, cap, &payload);
    assert_eq!(&req[0..4], b"ZAP\0");
    assert_eq!(u16::from_le_bytes([req[4], req[5]]), 2);
    assert_eq!(u16::from_le_bytes([req[6], req[7]]), 200u16 << 8);
    assert_eq!(u32::from_le_bytes(req[8..12].try_into().unwrap()), 16);
    assert_eq!(
        u32::from_le_bytes(req[12..16].try_into().unwrap()) as usize,
        44 + cap.len() + payload.len()
    );
    assert_eq!(u32::from_le_bytes(req[16..20].try_into().unwrap()), 0x0010);
    assert_eq!(u32::from_le_bytes(req[20..24].try_into().unwrap()), 99);
    assert_eq!(u32::from_le_bytes(req[24..28].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(req[28..32].try_into().unwrap()), 16);
    assert_eq!(
        u32::from_le_bytes(req[32..36].try_into().unwrap()) as usize,
        cap.len()
    );
    assert_eq!(
        u32::from_le_bytes(req[36..40].try_into().unwrap()) as usize,
        8 + cap.len()
    );
    assert_eq!(
        u32::from_le_bytes(req[40..44].try_into().unwrap()) as usize,
        payload.len()
    );
    assert_eq!(&req[44..44 + cap.len()], cap);
    assert_eq!(&req[44 + cap.len()..], payload.as_slice());

    let ack = encode_ack_payload(108);
    assert_eq!(ack.len(), 9);
    assert_eq!(ack[0], 1);
    assert_eq!(u64::from_le_bytes(ack[1..9].try_into().unwrap()), 108);

    let body_json = br#"{"event":"generation_updated","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"public","timestamp":"2026-12-28T01:00:00Z","data":{"stage":"public"}}"#;
    let push_bytes = encode_event_push(108, 7, "t-hanzo-zoo.public", body_json);
    assert_eq!(
        u32::from_le_bytes(push_bytes[0..4].try_into().unwrap()),
        0x0013
    );
    let push = decode_event_push(&push_bytes).unwrap();
    assert_eq!(push.seq, 108);
    assert_eq!(push.sub_id, 7);
    assert_eq!(push.topic, "t-hanzo-zoo.public");
    assert_eq!(push.payload, body_json);
    let ev = push.to_zoo_event();
    assert_eq!(ev.event, "generation_updated");
    assert_eq!(ev.species, "zen");
    assert_eq!(ev.generation, "zen7");
    assert_eq!(ev.data["stage"], json!("public"));

    let env1 = encode_zap_response(200, 99, &[1, 7, 0, 0, 0, 108, 0, 0, 0, 0, 0, 0, 0]);
    let env2 = encode_zap_response(200, 99, &push_bytes);
    let framed = encode_length_prefixed_envelopes(&[&env1, &env2]);
    let decoded = decode_length_prefixed_envelopes(&framed).unwrap();
    assert_eq!(decoded.len(), 2);
    let r1 = decode_zap_response(decoded[0]).unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.promise_id, 99);
    let sub_ack = decode_subscribe_ack(r1.body).unwrap();
    assert_eq!(
        sub_ack,
        ZapSubscribeAck {
            sub_id: 7,
            latest_seq: 108
        }
    );
    let r2 = decode_zap_response(decoded[1]).unwrap();
    assert_eq!(decode_event_push(r2.body).unwrap().seq, 108);
}

#[test]
fn subjects_and_urls_match_canonical_contract() {
    assert_eq!(zoo_subject(Some("hanzo"), false), "t-hanzo-zoo.public");
    assert_eq!(zoo_subject(Some("hanzo"), true), "t-hanzo-zoo.private");
    assert_eq!(zoo_subject(None, false), "zoo.public");
    assert_eq!(zoo_subject(Some("  "), false), "zoo.public");
    assert_eq!(zoo_subject(None, true), "zoo.private");

    assert_eq!(
        zap_url_for("https://api.hanzo.ai/").unwrap(),
        "https://api.hanzo.ai/v1/zap"
    );
    assert_eq!(
        ws_url_for("https://api.hanzo.ai/").unwrap(),
        "wss://api.hanzo.ai/v1/ws"
    );
    assert_eq!(
        ws_url_for("http://127.0.0.1:8080/").unwrap(),
        "ws://127.0.0.1:8080/v1/ws"
    );
    assert_eq!(
        ws_url_for("zap+pq://api.hanzo.ai").unwrap(),
        "wss://api.hanzo.ai/v1/ws"
    );
    assert!(ws_url_for("zap://api.hanzo.ai").is_err());
}

#[tokio::test]
async fn binary_http_zap_replay_decodes_ack_and_events() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        let body_start = loop {
            let n = sock.read(&mut chunk).await.unwrap();
            raw.extend_from_slice(&chunk[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&raw[..body_start]).to_string();
        assert!(head.starts_with("POST /v1/zap "));
        assert!(head
            .to_ascii_lowercase()
            .contains("content-type: application/x-zap"));
        let content_len: usize = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|v| v.trim().parse().unwrap())
            })
            .unwrap_or(0);
        while raw.len() < body_start + content_len {
            let n = sock.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        let (method, promise, cap, payload) =
            router_request_parts(&raw[body_start..body_start + content_len]).unwrap();
        assert_eq!(method, METHOD_SUBSCRIBE);
        assert_eq!(cap, b"tok-replay");
        assert_eq!(payload[0], 1);
        let sub_id = u32::from_le_bytes(payload[1..5].try_into().unwrap());
        let cursor = u64::from_le_bytes(payload[5..13].try_into().unwrap());
        assert_eq!(cursor, 50);
        let tlen = u16::from_le_bytes([payload[13], payload[14]]) as usize;
        assert_eq!(&payload[15..15 + tlen], b"t-hanzo-zoo.private");

        let mut ack_body = [0u8; 13];
        ack_body[0] = ZAP_CODEC_V1;
        ack_body[1..5].copy_from_slice(&sub_id.to_le_bytes());
        ack_body[5..13].copy_from_slice(&52u64.to_le_bytes());
        let ack_env = encode_zap_response(200, promise, &ack_body);

        let ev1_json = br#"{"event":"status_update","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"private","timestamp":"2026-12-28T01:00:01Z","data":{"kind":"gate","title":"BF16 12/12"}}"#;
        let push1 = encode_event_push(51, sub_id, "t-hanzo-zoo.private", ev1_json);
        let push1_env = encode_zap_response(200, promise, &push1);

        let ev2_json = br#"{"event":"audit_confirmed","org":"hanzo","family":"kai","species":"kai","generation":"kai1","visibility":"private","timestamp":"2026-12-28T01:00:02Z","data":{"artifact":"bf16:kai","confirmed":true}}"#;
        let push2 = encode_event_push(52, sub_id, "t-hanzo-zoo.private", ev2_json);
        let push2_env = encode_zap_response(200, promise, &push2);

        let framed = encode_length_prefixed_envelopes(&[&ack_env, &push1_env, &push2_env]);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {ZAP_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            framed.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        sock.write_all(&framed).await.unwrap();
    });

    let replay = subscribe_zap_replay(
        &format!("http://{addr}"),
        Some("tok-replay"),
        Some("hanzo"),
        &ZooStreamQuery {
            species: Some("zen".to_string()),
            include_private: true,
            cursor: 50,
            ..Default::default()
        },
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    server.await.unwrap();

    assert_eq!(replay.topic, "t-hanzo-zoo.private");
    assert_eq!(replay.latest_seq, 52);
    assert_eq!(replay.events.len(), 1);
    assert_eq!(replay.events[0].seq, 51);
    assert_eq!(replay.events[0].event, "status_update");
}

#[tokio::test]
async fn full_duplex_binary_ws_tracks_cursor_and_sends_acks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acked_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
    let acked_bg = Arc::clone(&acked_seqs);

    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();

        let first = ws.next().await.unwrap().unwrap();
        let Message::Binary(req_bytes) = first else {
            panic!("expected binary Subscribe frame");
        };
        let (method, promise, cap, payload) = router_request_parts(&req_bytes).unwrap();
        assert_eq!(method, METHOD_SUBSCRIBE);
        assert!(cap.is_empty(), "public subscribe requires zero auth cap");
        let sub_id = u32::from_le_bytes(payload[1..5].try_into().unwrap());
        let tlen = u16::from_le_bytes([payload[13], payload[14]]) as usize;
        assert_eq!(&payload[15..15 + tlen], b"t-hanzo-zoo.public");

        let mut ack_body = [0u8; 13];
        ack_body[0] = ZAP_CODEC_V1;
        ack_body[1..5].copy_from_slice(&sub_id.to_le_bytes());
        ack_body[5..13].copy_from_slice(&10u64.to_le_bytes());
        ws.send(Message::Binary(
            encode_zap_response(200, promise, &ack_body).into(),
        ))
        .await
        .unwrap();

        let ev1 = encode_event_push(
            11,
            sub_id,
            "t-hanzo-zoo.public",
            br#"{"event":"generation_updated","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"public","timestamp":"2026-12-28T01:01:00Z","data":{"id":"zen7","stage":"public"}}"#,
        );
        ws.send(Message::Binary(
            encode_zap_response(200, promise, &ev1).into(),
        ))
        .await
        .unwrap();

        let ev2 = encode_event_push(
            12,
            sub_id,
            "t-hanzo-zoo.public",
            br#"{"event":"audit_confirmed","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"public","timestamp":"2026-12-28T01:02:00Z","data":{"artifact":"ptq1_0:zen7","confirmed":true}}"#,
        );
        ws.send(Message::Binary(ev2.into())).await.unwrap();

        for _ in 0..2 {
            let msg = ws.next().await.unwrap().unwrap();
            let Message::Binary(b) = msg else {
                panic!("expected binary Ack frame");
            };
            let (m, p, _, pay) = router_request_parts(&b).unwrap();
            assert_eq!(m, METHOD_ACK);
            assert_eq!(pay.len(), 9);
            assert_eq!(pay[0], ZAP_CODEC_V1);
            let seq = u64::from_le_bytes(pay[1..9].try_into().unwrap());
            acked_bg.lock().unwrap().push(seq);
            ws.send(Message::Binary(encode_zap_response(200, p, &[1, 1]).into()))
                .await
                .unwrap();
        }
        let _ = ws.close(None).await;
    });

    let mut stream = ZooZapStream::connect(
        &format!("http://{addr}"),
        None,
        Some("hanzo"),
        ZooStreamQuery::default(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(stream.topic(), "t-hanzo-zoo.public");
    assert_eq!(stream.latest_seq(), 10);

    let e1 = stream.next_event().await.unwrap().unwrap();
    assert_eq!(e1.seq, 11);
    assert_eq!(e1.event, "generation_updated");

    let e2 = stream.next_event().await.unwrap().unwrap();
    assert_eq!(e2.seq, 12);
    assert_eq!(e2.event, "audit_confirmed");
    assert_eq!(stream.last_seq(), 12);

    assert!(stream.next_event().await.unwrap().is_none());
    server.await.unwrap();

    assert_eq!(*acked_seqs.lock().unwrap(), vec![11, 12]);
}
