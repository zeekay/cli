//! Full-duplex binary WebSocket (`/v1/ws`) ZAP v2 streaming tests for `hanzo zoo stream`.

use std::sync::{Arc, Mutex};

use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use hanzo_client::zap::router_request_parts;
use hanzo_client::zoo_zap::{
    encode_event_push, encode_zap_response, METHOD_ACK, METHOD_SUBSCRIBE,
};
use hanzo_client::ZooClient;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

use crate::commands::zoo::execute;
use crate::{Cli, Commands};

fn parse_zoo(argv: &[&str]) -> crate::commands::zoo_types::ZooArgs {
    use clap::CommandFactory;
    let owned: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
    let hoisted = crate::hoist(&Cli::command(), owned);
    let cli =
        Cli::try_parse_from(&hoisted).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
    match cli.command {
        Some(Commands::Zoo(args)) => *args,
        _ => panic!("expected Commands::Zoo for {argv:?}"),
    }
}

#[tokio::test]
#[allow(clippy::result_large_err)]
async fn cli_zoo_stream_runs_full_duplex_binary_ws_and_acks_events() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acked = Arc::new(Mutex::new(Vec::<u64>::new()));
    let acked_bg = Arc::clone(&acked);

    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_hdr_async(
            sock,
            |req: &tokio_tungstenite::tungstenite::handshake::server::Request, resp| {
                assert_eq!(req.uri().path(), "/v1/ws");
                assert_eq!(
                    req.headers().get("authorization").and_then(|v| v.to_str().ok()),
                    Some("Bearer ws-tok")
                );
                Ok(resp)
            },
        )
        .await
        .unwrap();

        let Message::Binary(sub_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Subscribe frame");
        };
        let (method, promise, cap, payload) = router_request_parts(&sub_raw).unwrap();
        assert_eq!(method, METHOD_SUBSCRIBE);
        assert_eq!(cap, b"ws-tok");
        let sub_id = u32::from_le_bytes(payload[1..5].try_into().unwrap());
        assert_eq!(u64::from_le_bytes(payload[5..13].try_into().unwrap()), 100);
        let tlen = u16::from_le_bytes([payload[13], payload[14]]) as usize;
        assert_eq!(&payload[15..15 + tlen], b"t-hanzo-zoo.private");

        let mut ack = [0u8; 13];
        ack[0] = 1;
        ack[1..5].copy_from_slice(&sub_id.to_le_bytes());
        ack[5..13].copy_from_slice(&102u64.to_le_bytes());
        ws.send(Message::Binary(encode_zap_response(200, promise, &ack).into()))
            .await
            .unwrap();

        let frames = [
            (
                101u64,
                br#"{"event":"generation_updated","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"private","timestamp":"2026-12-28T01:00:00Z","data":{"id":"zen7","stage":"public","gate":{"bf16_gates_passed":12,"quant_gates_passed":12,"gate_total":12}}}"#.as_slice(),
            ),
            (
                102u64,
                br#"{"event":"audit_confirmed","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"private","timestamp":"2026-12-28T01:00:01Z","data":{"artifact":"ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF","confirmed":true}}"#.as_slice(),
            ),
        ];
        for (seq, body) in frames {
            let push = encode_event_push(seq, sub_id, "t-hanzo-zoo.private", body);
            ws.send(Message::Binary(encode_zap_response(200, promise, &push).into()))
                .await
                .unwrap();
        }
        for _ in 0..2 {
            let Message::Binary(ack_raw) = ws.next().await.unwrap().unwrap() else {
                panic!("expected binary Ack frame");
            };
            let (m, p, _, pay) = router_request_parts(&ack_raw).unwrap();
            assert_eq!(m, METHOD_ACK);
            acked_bg
                .lock()
                .unwrap()
                .push(u64::from_le_bytes(pay[1..9].try_into().unwrap()));
            ws.send(Message::Binary(encode_zap_response(200, p, &[1, 1]).into()))
                .await
                .unwrap();
        }
        let _ = ws.close(None).await;
    });

    let client = ZooClient::with_token("ws-tok")
        .base(format!("http://{addr}"))
        .org("hanzo");
    let args = parse_zoo(&[
        "hanzo", "zoo", "stream", "--org", "hanzo", "--include-private", "--cursor", "100",
    ]);
    let mut buf = Vec::new();
    execute(&client, args, &mut buf).await.unwrap();
    server.await.unwrap();

    let output = String::from_utf8(buf).unwrap();
    assert!(
        output.contains("[generation_updated #101] zen/zen7 stage=public"),
        "{output}"
    );
    assert!(output.contains("[audit_confirmed #102] zen/zen7"), "{output}");
    assert_eq!(*acked.lock().unwrap(), vec![101, 102]);
}
