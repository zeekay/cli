use super::*;

#[test]
fn the_kubeconfig_is_pointed_at_the_forwarded_port() {
    let yaml = "apiVersion: v1\nclusters:\n- cluster:\n    server: https://10.0.2.15:6443\n    certificate-authority-data: AAA\n";
    let out = rewrite_server(yaml);
    assert!(
        out.contains("    server: https://127.0.0.1:6443\n"),
        "{out}"
    );
    assert!(!out.contains("10.0.2.15"), "{out}");
    assert!(out.contains("certificate-authority-data: AAA"), "{out}");
    assert_eq!(
        rewrite_server("# the server: line\n"),
        "# the server: line\n"
    );
}

#[test]
fn the_kubeconfig_is_filed_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".hanzo").join("kube.yml");
    write_kubeconfig(&path, "apiVersion: v1\n").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "apiVersion: v1\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
    }
}

#[test]
fn kubeconfig_parses_mtls_credentials_and_server() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let ca = b64.encode(b"CA-PEM");
    let cert = b64.encode(b"CERT-PEM");
    let key = b64.encode(b"KEY-PEM");
    let yaml = format!(
        "apiVersion: v1\nclusters:\n- cluster:\n    server: https://127.0.0.1:6443/\n    certificate-authority-data: {ca}\n  name: default\nusers:\n- name: default\n  user:\n    client-certificate-data: {cert}\n    client-key-data: {key}\n"
    );
    let auth = KubeClient::parse_kubeconfig(&yaml).unwrap();
    assert_eq!(auth.server, "https://127.0.0.1:6443");
    assert_eq!(auth.ca_pem.as_deref(), Some(b"CA-PEM".as_slice()));
    assert_eq!(
        auth.client_pem.as_deref(),
        Some(b"CERT-PEM\nKEY-PEM".as_slice())
    );
}

#[tokio::test]
async fn kube_client_retries_transient_eof_resets_and_503_responses() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    assert!(is_transient_kube_error_msg(
        "error trying to connect: client error (Connect): tls handshake eof"
    ));
    assert!(is_transient_kube_error_msg("connection reset by peer"));
    assert!(is_transient_apiserver_status(
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    ));
    assert!(!is_transient_apiserver_status(
        reqwest::StatusCode::FORBIDDEN
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        // 1st attempt: abrupt EOF before sending any HTTP bytes (simulates reset / handshake drop)
        let (s1, _) = listener.accept().unwrap();
        drop(s1);

        // 2nd attempt: transient 503 apiserver warming up
        let (mut s2, _) = listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = s2.read(&mut buf);
        let _ = s2.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy");
        drop(s2);

        // 3rd attempt: 200 OK JSON Deployment
        let (mut s3, _) = listener.accept().unwrap();
        let _ = s3.read(&mut buf);
        let body = r#"{"metadata":{"generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1,"readyReplicas":1,"availableReplicas":1}}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s3.write_all(reply.as_bytes()).unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let kc = dir.path().join("kubeconfig.yaml");
    std::fs::write(
        &kc,
        format!(
            "apiVersion: v1\nclusters:\n- name: local\n  cluster:\n    server: http://{addr}\nusers:\n- name: local\n  user:\n    token: test-token\n"
        ),
    )
    .unwrap();

    let kube = KubeClient::from_kubeconfig(&kc).unwrap();
    kube.rollout("hanzo", "cloud", Duration::from_secs(10))
        .await
        .unwrap();
    server.join().unwrap();
}

#[test]
fn kubeconfig_rejects_insecure_skip_tls_verify_on_https() {
    let yaml = r#"
apiVersion: v1
clusters:
- name: prod
  cluster:
    server: https://k8s.hanzo.ai:6443
    insecure-skip-tls-verify: true
users:
- name: prod
  user:
    token: test-token
"#;
    let err = match KubeClient::parse_kubeconfig(yaml) {
        Ok(_) => panic!("HTTPS kubeconfig with insecure-skip-tls-verify: true must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("insecure-skip-tls-verify"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn kubeconfig_rejects_https_without_ca() {
    let yaml = r#"
apiVersion: v1
clusters:
- name: prod
  cluster:
    server: https://k8s.hanzo.ai:6443
users:
- name: prod
  user:
    token: test-token
"#;
    let err = match KubeClient::parse_kubeconfig(yaml) {
        Ok(_) => panic!("HTTPS kubeconfig without CA must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("certificate-authority-data"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn native_linux_kubeconfig_and_stale_kubeconfig_errors_include_remediation() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("k3s.yaml");
    let dest = dir.path().join("kube.yml");
    std::fs::write(&src, "server: https://0.0.0.0:6443\n").unwrap();

    let adopted = adopt_native_linux_kubeconfig_from(&[&src], &dest).unwrap();
    assert_eq!(adopted, dest);
    assert_eq!(
        std::fs::read_to_string(&dest).unwrap(),
        "server: https://127.0.0.1:6443\n"
    );

    let missing_dest = dir.path().join("absent-dest.yaml");
    let missing_src = dir.path().join("absent-src.yaml");
    let missing_err = adopt_native_linux_kubeconfig_from(&[&missing_src], &missing_dest)
        .unwrap_err()
        .to_string();
    assert!(
        missing_err.contains("no readable kubeconfig was found"),
        "{missing_err}"
    );

    let denied_err = classify_kubeconfig_adoption_error(
        Some(Path::new("/etc/rancher/k3s/k3s.yaml")),
        &[Path::new("/etc/rancher/k3s/k3s.yaml")],
        Path::new("/home/dev/.hanzo/kube.yml"),
    )
    .to_string();
    assert!(
        denied_err.contains("permission denied reading"),
        "{denied_err}"
    );
    assert!(denied_err.contains("sudo install -m 600"), "{denied_err}");

    let corrupt = dir.path().join("corrupt.yaml");
    std::fs::write(&corrupt, "not: [valid: kubeconfig").unwrap();
    let err = KubeClient::from_kubeconfig(&corrupt)
        .err()
        .expect("corrupt kubeconfig must fail")
        .to_string();
    assert!(err.contains("rm -f"), "{err}");
    assert!(err.contains("hanzo start"), "{err}");

    let absent = dir.path().join("does-not-exist.yaml");
    let err = KubeClient::from_kubeconfig(&absent)
        .err()
        .expect("missing kubeconfig must fail")
        .to_string();
    assert!(err.contains("rm -f"), "{err}");
}

#[test]
fn canonical_kubeconfig_path_prefers_dot_hanzo_kube_yml_with_legacy_fallback() {
    let canonical = kubeconfig_path().unwrap();
    assert!(
        canonical.ends_with(Path::new(".hanzo").join("kube.yml")),
        "expected ~/.hanzo/kube.yml, got {}",
        canonical.display()
    );

    let dir = tempfile::tempdir().unwrap();
    assert_eq!(existing_local_kubeconfig_in(dir.path()), None);

    let legacy = dir.path().join(".kube").join("hanzo.yaml");
    std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    std::fs::write(&legacy, "apiVersion: v1\n").unwrap();
    assert_eq!(
        existing_local_kubeconfig_in(dir.path()),
        Some(legacy.clone())
    );

    let new_path = dir.path().join(".hanzo").join("kube.yml");
    std::fs::create_dir_all(new_path.parent().unwrap()).unwrap();
    std::fs::write(&new_path, "apiVersion: v1\n").unwrap();
    assert_eq!(existing_local_kubeconfig_in(dir.path()), Some(new_path));
}
