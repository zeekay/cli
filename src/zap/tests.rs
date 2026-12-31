//! Unit & socket tests for pure binary `ZAP\0` v2 RPC over Binary WebSocket (`OP_BIN = 0x2`).

use super::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

fn encode_test_rpc_response(version: u16, status: u16, req_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(HEADER + RESP_ROOT_SIZE + payload.len() + 8);
    f.extend_from_slice(MAGIC);
    f.extend_from_slice(&version.to_le_bytes());
    f.extend_from_slice(&(FRAME_RPC_RESP << 8).to_le_bytes());
    f.extend_from_slice(&(HEADER as u32).to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());
    f.resize(HEADER + RESP_ROOT_SIZE, 0);
    f[HEADER..HEADER + 2].copy_from_slice(&status.to_le_bytes());
    f[HEADER + 4..HEADER + 8].copy_from_slice(&req_id.to_le_bytes());
    put_var(&mut f, HEADER + RESP_PAYLOAD, payload);
    let padded = (f.len() + 7) & !7;
    f.resize(padded, 0);
    let size = f.len() as u32;
    f[12..16].copy_from_slice(&size.to_le_bytes());
    f
}

async fn mock_ws_accept_and_read_one(conn: &mut tokio::net::UnixStream) -> Vec<u8> {
    let (rh, mut wh) = conn.split();
    let mut reader = BufReader::new(rh);
    let mut line = String::new();
    let mut key = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.unwrap();
        assert!(n > 0);
        let t = line.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                key = v.trim().to_string();
            }
        }
    }
    let accept = ws_accept_key(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Protocol: zap\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    wh.write_all(resp.as_bytes()).await.unwrap();
    wh.flush().await.unwrap();

    let mut h2 = [0u8; 2];
    reader.read_exact(&mut h2).await.unwrap();
    assert_eq!(h2[0], 0x80 | WS_OP_BIN);
    let masked = (h2[1] & 0x80) != 0;
    assert!(masked);
    let len7 = (h2[1] & 0x7F) as usize;
    let plen = if len7 == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext).await.unwrap();
        u16::from_be_bytes(ext) as usize
    } else {
        len7
    };
    let mut mask = [0u8; 4];
    reader.read_exact(&mut mask).await.unwrap();
    let mut body = vec![0u8; plen];
    reader.read_exact(&mut body).await.unwrap();
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    body
}

async fn mock_ws_write_server_bin(conn: &mut tokio::net::UnixStream, payload: &[u8]) {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | WS_OP_BIN);
    if payload.len() <= 125 {
        out.push(payload.len() as u8);
    } else {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(payload);
    conn.write_all(&out).await.unwrap();
    conn.flush().await.unwrap();
}

#[test]
fn pure_binary_zap_v2_request_contains_zero_http_strings() {
    let req = encode_rpc_request(7, "POST", "/v1/kv", "tok-123", "hanzo", br#"{"a":1}"#);
    assert_eq!(&req[0..4], b"ZAP\0");
    assert_eq!(u16::from_le_bytes([req[4], req[5]]), 2);
    assert_eq!(u16::from_le_bytes([req[6], req[7]]) >> 8, FRAME_RPC_REQ);
    assert_eq!(req.len() % 8, 0);
    assert!(!req.windows(8).any(|w| w == b"HTTP/1.1"));
    assert!(!req.windows(8).any(|w| w == b"ZAP-HTTP"));
    assert!(!req.windows(6).any(|w| w == b"Bearer"));
}

#[test]
fn response_decoder_rejects_legacy_zaphttp_v1_and_truncated_frames() {
    // Legacy v1 ZAP-HTTP frame must be rejected fail-closed.
    let v1 = encode_test_rpc_response(1, 200, 1, b"ok");
    assert!(decode_rpc_response(&v1).is_err());

    let mut bad = encode_test_rpc_response(2, 200, 1, b"ok");
    let slot = HEADER + RESP_PAYLOAD;
    bad[slot..slot + 4].copy_from_slice(&9999u32.to_le_bytes());
    bad[slot + 4..slot + 8].copy_from_slice(&9999u32.to_le_bytes());
    assert!(decode_rpc_response(&bad).is_err());

    assert!(decode_rpc_response(&[0u8; 40]).is_err());
}

#[tokio::test]
async fn send_bytes_with_org_streams_pure_binary_zap_over_websocket() {
    let dir = std::env::temp_dir().join(format!("zap-ws-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("hanzod.zap.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).unwrap();

    let srv = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let req = mock_ws_accept_and_read_one(&mut conn).await;
        assert_eq!(&req[0..4], b"ZAP\0");
        assert_eq!(u16::from_le_bytes([req[4], req[5]]), 2);
        assert_eq!(req[HEADER + REQ_VERB], 0); // GET
        let size = u32::from_le_bytes(req[12..16].try_into().unwrap()) as usize;
        assert_eq!(
            read_var(&req, size, HEADER + REQ_TARGET).unwrap(),
            b"/v1/node"
        );
        assert_eq!(
            read_var(&req, size, HEADER + REQ_BEARER).unwrap(),
            b"tok-xyz"
        );
        assert_eq!(
            read_var(&req, size, HEADER + REQ_ORG).unwrap(),
            b"org-hanzo"
        );

        let resp = encode_test_rpc_response(2, 200, 1, br#"{"status":"ok"}"#);
        mock_ws_write_server_bin(&mut conn, &resp).await;
    });

    let (status, body) = send_bytes_with_org(
        &sock,
        &Method::GET,
        "/v1/node",
        "tok-xyz",
        Some("org-hanzo"),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, br#"{"status":"ok"}"#);
    srv.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parse_endpoint_accepts_pq_tls_and_loopback_and_rejects_remote_plaintext() {
    assert_eq!(
        parse_endpoint("zap+pq://zap.hanzo.ai").unwrap(),
        ZapEndpoint::Tls {
            host: "zap.hanzo.ai".into(),
            port: DEFAULT_ZAP_TLS_PORT,
            sni: "zap.hanzo.ai".into(),
        }
    );
    assert_eq!(
        parse_endpoint("zaps://zap.hanzo.ai:8443/").unwrap(),
        ZapEndpoint::Tls {
            host: "zap.hanzo.ai".into(),
            port: 8443,
            sni: "zap.hanzo.ai".into(),
        }
    );
    assert_eq!(
        parse_endpoint("zap://127.0.0.1:9650").unwrap(),
        ZapEndpoint::TcpLoopback {
            host: "127.0.0.1".into(),
            port: 9650,
        }
    );
    assert_eq!(
        parse_endpoint("zap://[::1]:9655").unwrap(),
        ZapEndpoint::TcpLoopback {
            host: "::1".into(),
            port: 9655,
        }
    );
    assert!(
        parse_endpoint("zap://api.hanzo.ai:9650").is_err(),
        "remote plaintext zap:// must fail closed"
    );
    assert!(
        parse_endpoint("zap+tcp://10.0.0.5:9650").is_err(),
        "non-loopback plaintext zap+tcp:// must fail closed"
    );
}

#[tokio::test]
async fn send_endpoint_roundtrips_over_loopback_tcp() {
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let (rh, mut wh) = conn.into_split();
        let mut reader = BufReader::new(rh);
        ::zap::ws::tokio_ws::accept(&mut reader, &mut wh)
            .await
            .unwrap();
        let mut req = Vec::new();
        assert!(
            ::zap::ws::tokio_ws::read_bin_into(&mut reader, &mut wh, true, &mut req)
                .await
                .unwrap()
        );
        let resp = encode_test_rpc_response(VERSION_2, 200, 1, br#"{"status":"ok"}"#);
        ::zap::ws::tokio_ws::write_server_bin(&mut wh, &resp)
            .await
            .unwrap();
        req
    });
    let ep = parse_endpoint(&format!("zap://127.0.0.1:{}", addr.port())).unwrap();
    let reply = send_endpoint_with_org(
        &ep,
        &Method::GET,
        "/v1/dns/health",
        "tok-tcp",
        Some("hanzo"),
        None,
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["status"], "ok");
    let req_frame = srv.await.unwrap();
    assert!(
        !req_frame.windows(8).any(|w| w == b"HTTP/1.1"),
        "pure binary ZAP v2 must carry zero HTTP/1.1 strings"
    );
    let target = read_var(&req_frame, req_frame.len(), HEADER + REQ_TARGET).unwrap();
    assert_eq!(target, b"/v1/dns/health");
}

#[test]
fn pure_pq_tls_bundle_discovery_precedence() {
    use std::collections::HashMap;
    use std::fs;

    let tmp = tempfile::tempdir().unwrap();
    let mk_dir = |name: &str| {
        let d = tmp.path().join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("tls.crt"), b"cert").unwrap();
        fs::write(d.join("tls.key"), b"key").unwrap();
        fs::write(d.join("ca.crt"), b"ca").unwrap();
        d
    };

    let d_pq = mk_dir("hanzo-pq");
    let d_zap = mk_dir("zap-tls");
    let d_def = mk_dir("etc-default");
    let home = tmp.path().join("home");
    let d_home = home.join("local-prod").join("pq-zap-tls");
    fs::create_dir_all(&d_home).unwrap();
    fs::write(d_home.join("tls.crt"), b"cert").unwrap();
    fs::write(d_home.join("tls.key"), b"key").unwrap();
    fs::write(d_home.join("ca.crt"), b"ca").unwrap();

    // 1. HANZO_PQ_TLS_DIR wins over ZAP_TLS_DIR, default, and home.
    let mut env = HashMap::new();
    env.insert(
        "HANZO_PQ_TLS_DIR".to_string(),
        d_pq.to_string_lossy().into_owned(),
    );
    env.insert(
        "ZAP_TLS_DIR".to_string(),
        d_zap.to_string_lossy().into_owned(),
    );
    let b = pq_tls::discover_pq_tls_bundle_from(|k| env.get(k).cloned(), Some(&home), &d_def)
        .expect("HANZO_PQ_TLS_DIR bundle");
    assert_eq!(b.cert_path, d_pq.join("tls.crt"));
    assert_eq!(b.server_name, pq_tls::DEFAULT_PQ_MESH_SNI);

    // 2. ZAP_TLS_DIR wins when HANZO_PQ_TLS_DIR is absent.
    env.remove("HANZO_PQ_TLS_DIR");
    let b = pq_tls::discover_pq_tls_bundle_from(|k| env.get(k).cloned(), Some(&home), &d_def)
        .expect("ZAP_TLS_DIR bundle");
    assert_eq!(b.cert_path, d_zap.join("tls.crt"));

    // 3. Default /etc/hanzo/pq-zap-tls wins over ~/local-prod/pq-zap-tls.
    env.clear();
    let b = pq_tls::discover_pq_tls_bundle_from(|k| env.get(k).cloned(), Some(&home), &d_def)
        .expect("default dir bundle");
    assert_eq!(b.cert_path, d_def.join("tls.crt"));

    // 4. ~/local-prod/pq-zap-tls used when default dir is absent.
    let missing = tmp.path().join("nonexistent");
    let b = pq_tls::discover_pq_tls_bundle_from(|k| env.get(k).cloned(), Some(&home), &missing)
        .expect("home local-prod bundle");
    assert_eq!(b.cert_path, d_home.join("tls.crt"));

    // 5. None when no bundle exists anywhere.
    let empty_home = tmp.path().join("empty-home");
    assert!(pq_tls::discover_pq_tls_bundle_from(
        |k| env.get(k).cloned(),
        Some(&empty_home),
        &missing
    )
    .is_none());
}

#[test]
fn pure_pq_crypto_provider_pins_mlkem1024_only_and_roundtrips_mldsa65_pkcs8() {
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes};

    let provider = pq_tls::pure_pq_crypto_provider();
    assert_eq!(provider.kx_groups.len(), 1);
    assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::MLKEM1024);

    // ML-KEM-1024 key exchange roundtrip.
    let client_kx = provider.kx_groups[0].start().unwrap();
    let server_done = provider.kx_groups[0]
        .start_and_complete(client_kx.pub_key())
        .unwrap();
    assert_eq!(server_done.group, rustls::NamedGroup::MLKEM1024);
    let client_ss = client_kx.complete(&server_done.pub_key).unwrap();
    assert_eq!(client_ss.secret_bytes(), server_done.secret.secret_bytes());

    // Build an RFC 9881 ML-DSA-65 PKCS#8 seed key:
    // SEQUENCE { INTEGER 0, SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, OCTET STRING { [0] 32B seed } }
    let seed = [0x42u8; 32];
    let (expected_pk, _) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let mut inner_seed = vec![0x80, 32];
    inner_seed.extend_from_slice(&seed);
    let mut pkcs8_body = Vec::new();
    pkcs8_body.extend_from_slice(&[0x02, 0x01, 0x00]); // version 0
    pkcs8_body.extend_from_slice(&[
        0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    ]); // ML-DSA-65 OID
    pkcs8_body.push(0x04);
    pkcs8_body.push(inner_seed.len() as u8);
    pkcs8_body.extend_from_slice(&inner_seed);
    let mut pkcs8 = vec![0x30, pkcs8_body.len() as u8];
    pkcs8.extend_from_slice(&pkcs8_body);

    let parsed = pq_tls::MlDsaPrivateKey::from_pkcs8_der(&pkcs8).unwrap();
    let msg = b"hanzo-pure-pq-zap-tls13-verify";
    let sig = parsed.sign_pure(msg).unwrap();
    assert_eq!(sig.len(), ml_dsa_65::SIG_LEN);
    let pk_check = pq_tls::MlDsaPublicKey::Dsa65(
        ml_dsa_65::PublicKey::try_from_bytes(expected_pk.into_bytes()).unwrap(),
    );
    assert!(pk_check.verify(msg, &sig));

    // Classical ECDSA P-256 PKCS#8 OID (1.2.840.10045.2.1) MUST be rejected fail-closed.
    let classical_pkcs8: &[u8] = &[
        0x30, 0x16, 0x02, 0x01, 0x00, 0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02,
        0x01, 0x04, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    ];
    let err = pq_tls::MlDsaPrivateKey::from_pkcs8_der(classical_pkcs8).unwrap_err();
    assert!(err.to_string().contains("non-ML-DSA"), "{err}");
}
