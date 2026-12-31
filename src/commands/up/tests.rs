use super::kube::*;
use super::manifest::*;
use super::*;
use crate::commands::vm::wire::{launched, line, peer};
use base64::Engine;
use serde_json::json;

mod kubeconfig;

fn boot() -> Boot {
    Boot {
        cpus: 4,
        memory_mb: 4096,
        disk_mb: 16384,
        cloud: "ghcr.io/hanzoai/cloud@sha256:c10d".into(),
        staged: None,
        iam_issuer: None,
        ai_base_url: None,
        strict_registry: false,
        local: None,
    }
}

#[test]
fn select_cloud_image_prefers_hanzo_oci_and_enforces_strict_registry() {
    assert_eq!(select_cloud_image(CLOUD, false, true).unwrap(), CLOUD_OCI);
    assert_eq!(select_cloud_image(CLOUD, false, false).unwrap(), CLOUD);
    assert_eq!(select_cloud_image(CLOUD, true, false).unwrap(), CLOUD_OCI);
    assert!(select_cloud_image("ghcr.io/hanzoai/cloud@sha256:aa", true, true).is_err());
    assert_eq!(
        select_cloud_image("oci.hanzo.ai/hanzoai/cloud@sha256:aa", true, true).unwrap(),
        "oci.hanzo.ai/hanzoai/cloud@sha256:aa"
    );
}

#[tokio::test]
async fn pin_cloud_image_falls_back_to_ghcr_when_opportunistic_oci_fails() {
    let mut tried = Vec::new();
    let pinned = pin_cloud_image_with(CLOUD, false, true, |reference| {
        tried.push(reference.clone());
        async move {
            if reference == CLOUD_OCI {
                anyhow::bail!(
                    "https://oci.hanzo.ai/v2/hanzoai/cloud/manifests/main: HTTP 404 Not Found"
                );
            }
            Ok(format!("{reference}@sha256:ok"))
        }
    })
    .await
    .unwrap();
    assert_eq!(tried, vec![CLOUD_OCI, CLOUD]);
    assert_eq!(pinned, format!("{CLOUD}@sha256:ok"));
}

#[tokio::test]
async fn pin_cloud_image_strict_mode_never_falls_back_to_ghcr() {
    let mut tried = Vec::new();
    let err = pin_cloud_image_with(CLOUD, true, true, |reference| {
        tried.push(reference.clone());
        async move {
            anyhow::bail!(
                "https://oci.hanzo.ai/v2/hanzoai/cloud/manifests/main: HTTP 404 Not Found"
            );
        }
    })
    .await
    .unwrap_err();
    assert_eq!(tried, vec![CLOUD_OCI]);
    assert!(err.to_string().contains("404"), "{err}");
}

#[tokio::test]
async fn pin_cloud_image_explicit_oci_request_does_not_fallback() {
    let mut tried = Vec::new();
    let err = pin_cloud_image_with(CLOUD_OCI, false, true, |reference| {
        tried.push(reference.clone());
        async move {
            anyhow::bail!(
                "https://oci.hanzo.ai/v2/hanzoai/cloud/manifests/main: HTTP 404 Not Found"
            );
        }
    })
    .await
    .unwrap_err();
    assert_eq!(tried, vec![CLOUD_OCI]);
    assert!(err.to_string().contains("404"), "{err}");
}

#[test]
fn workload_for_injects_staged_iam_and_ai_env_and_changes_measurement() {
    let plain = workload("oci.hanzo.ai/hanzoai/cloud@sha256:aa");
    let fc = workload_for(&Boot {
        cpus: 4,
        memory_mb: 4096,
        disk_mb: 16384,
        cloud: "oci.hanzo.ai/hanzoai/cloud@sha256:aa".into(),
        staged: Some("fanclub".into()),
        iam_issuer: Some("https://hanzo.ai".into()),
        ai_base_url: Some("https://api.hanzo.ai".into()),
        strict_registry: true,
        local: None,
    })
    .unwrap();
    assert!(plain.contains("name: IAM_DEV_BOOTSTRAP"), "{plain}");
    assert!(plain.contains("name: IAM_DEV_HOST_RELATIVE"), "{plain}");
    assert!(fc.contains("name: IAM_DEV_BOOTSTRAP"), "{fc}");
    assert!(!fc.contains("name: IAM_DEV_HOST_RELATIVE"), "{fc}");
    assert!(fc.contains("name: CLOUD_ENABLE_STAGED"), "{fc}");
    assert!(fc.contains("value: \"fanclub\""), "{fc}");
    assert!(fc.contains("name: CLOUD_IAM_ISSUER"), "{fc}");
    assert!(fc.contains("value: \"https://hanzo.ai\""), "{fc}");
    assert!(fc.contains("name: CLOUD_AI_BASE_URL"), "{fc}");
    assert!(fc.contains("value: \"https://api.hanzo.ai\""), "{fc}");
    assert_ne!(
        deployed("oci.hanzo.ai/hanzoai/cloud@sha256:aa", &plain).register(),
        deployed("oci.hanzo.ai/hanzoai/cloud@sha256:aa", &fc).register()
    );
}

#[test]
fn static_ts_and_json_app_manifest_parse_without_executing_ts() {
    let parsed = parse_static_ts_manifest(
        r#"
        export default {
          cloud: "oci.hanzo.ai/hanzoai/cloud:latest",
          staged: "fanclub",
          iamIssuer: "https://hanzo.ai",
          aiBaseUrl: "https://api.hanzo.ai",
          strictRegistry: true,
        };
        "#,
    );
    assert_eq!(parsed.cloud.as_deref(), Some(CLOUD_OCI));
    assert_eq!(parsed.staged.as_deref(), Some("fanclub"));
    assert_eq!(parsed.iam_issuer.as_deref(), Some("https://hanzo.ai"));
    assert_eq!(parsed.ai_base_url.as_deref(), Some("https://api.hanzo.ai"));
    assert!(parsed.strict_registry);
}

#[test]
fn the_vm_is_booted_with_the_stdio_wire_and_the_forwards() {
    let cp = checkpoint();
    assert_eq!(
        run_args(&boot()),
        [
            "run",
            "--stdio",
            "--allow-net",
            "--cpus",
            "4",
            "--memory",
            "4096",
            "--disk-size",
            "16384",
            "-p",
            "6443:6443",
            "-p",
            "36930:30080",
            "-p",
            "36943:30443",
            "--from",
            cp.as_str(),
        ]
    );
}

#[test]
fn the_workload_deploys_the_pinned_image_on_the_forwarded_port() {
    let y = workload("ghcr.io/hanzoai/cloud@sha256:c10d");
    assert!(
        y.contains("image: ghcr.io/hanzoai/cloud@sha256:c10d"),
        "{y}"
    );
    assert!(y.contains("nodePort: 30080"), "{y}");
    assert!(y.contains("containerPort: 8080"), "{y}");
    assert!(y.contains("namespace: hanzo"), "{y}");
    assert!(
        y.contains("path: /readyz\n              port: 8080"),
        "readinessProbe must target API port 8080:\n{y}"
    );
    assert!(
        y.contains("path: /healthz\n              port: 8080"),
        "livenessProbe must target API port 8080:\n{y}"
    );
    assert!(
        !y.contains("port: 9090"),
        "probes must not target unbound legacy port 9090:\n{y}"
    );
    // Half of what the node does not keep for itself, so two fit (budget.rs), and
    // enough for the host to hold the apps it starts with itself.
    assert!(
        y.contains("memory: 1664Mi"),
        "default 4GiB VM must request 1664Mi: two fit the node, and Warm covers the pinned apps:\n{y}"
    );
    assert!(y.contains("serviceAccountName: cloud"), "{y}");
    assert!(y.contains("imagePullPolicy: IfNotPresent"), "{y}");
    assert!(y.contains("claimName: cloud-data"), "{y}");
    assert!(!y.contains("name: data\n          emptyDir"), "{y}");
    assert!(
        y.contains("name: CLOUD_PUBSUB_MAX_STORE\n              value: \"1073741824\""),
        "a 16 GiB disk gives the bus a 1 GiB store:\n{y}"
    );
    assert!(y.contains("fieldPath: spec.nodeName"), "{y}");
    for env in ["ZIP_RUNTIME_DIR", "CLOUD_MEMORY_REQUEST_MIB"] {
        assert!(y.contains(env), "{env} missing from\n{y}");
    }
    assert!(y.contains("secretKeyRef"), "{y}");
    assert!(!y.contains("stringData"), "{y}");
}

#[test]
fn the_key_is_fresh_every_time() {
    let (a, b) = (key(), key());
    assert_ne!(a, b);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&a)
            .unwrap()
            .len(),
        32
    );
}

#[test]
fn the_ground_carries_no_secret() {
    let y = ground(8192);
    assert!(y.contains("kind: Namespace"), "{y}");
    for leak in ["kind: Secret", "stringData", "master:"] {
        assert!(
            !y.contains(leak),
            "the ground must not carry `{leak}`:\n{y}"
        );
    }
    // The workload is not in k3s's manifests directory: the supervisor applies it
    // once the pod's credentials exist.
    assert!(GROUND.contains("/server/manifests/"), "{GROUND}");
    assert!(!WORKLOAD.contains("/server/manifests/"), "{WORKLOAD}");
}

/// Cloud runs as its own account, and what that account may ask is the requests
/// Cloud makes: reads, each in the one place it is made. Never a wildcard, never a
/// verb that writes, never the namespace's default account.
#[test]
fn the_ground_grants_what_cloud_asks_and_no_more() {
    let y = ground(8192);
    assert!(
        y.contains("kind: ServiceAccount\nmetadata:\n  name: cloud\n  namespace: hanzo"),
        "{y}"
    );
    assert!(
        y.contains("kind: PersistentVolumeClaim\nmetadata:\n  name: cloud-data"),
        "{y}"
    );
    assert!(y.contains("storage: 8192Mi"), "{y}");
    for forbidden in [
        "cluster-admin",
        "\"*\"",
        "name: default",
        "create",
        "delete",
        "patch",
        "update",
        "secrets",
    ] {
        assert!(
            !y.contains(forbidden),
            "the ground must not grant `{forbidden}`:\n{y}"
        );
    }
    let rules: Vec<&str> = y
        .lines()
        .filter(|l| l.trim_start().starts_with("verbs:"))
        .collect();
    assert_eq!(rules.len(), 4, "{rules:?}");
    assert_eq!(
        rules
            .iter()
            .filter(|r| r.contains("[\"list\", \"watch\"]"))
            .count(),
        1,
        "{rules:?}"
    );
    assert_eq!(
        rules.iter().filter(|r| r.contains("[\"list\"]")).count(),
        3,
        "{rules:?}"
    );
    // Every binding names the one account, in the one namespace.
    assert_eq!(
        y.matches("kind: ServiceAccount\n    name: cloud\n    namespace: hanzo")
            .count(),
        3,
        "{y}"
    );
}

/// A local build is in the node's store or nowhere: the kubelet is told never to
/// pull it, so its absence is an error and not another image.
#[test]
fn a_local_build_is_never_pulled() {
    let y = workload_for(&Boot {
        cloud: "hanzo.local/hanzo-inc/cloud:0123456789abcdef".into(),
        ..boot()
    })
    .unwrap();
    assert!(
        y.contains("image: hanzo.local/hanzo-inc/cloud:0123456789abcdef"),
        "{y}"
    );
    assert!(y.contains("imagePullPolicy: Never"), "{y}");
    assert!(!y.contains("IfNotPresent"), "{y}");
}

/// A runtime too small for Cloud is refused when the workload is written, with the
/// arithmetic, rather than left to the scheduler to refuse a pod at a time.
#[test]
fn the_workload_is_refused_on_a_runtime_it_does_not_fit() {
    let e = workload_for(&Boot {
        memory_mb: 2048,
        ..boot()
    })
    .unwrap_err()
    .to_string();
    assert!(e.contains("2048 MiB of memory"), "{e}");
    // The ground is still laid: a runtime started for something else has a namespace.
    assert!(ground_for(&Boot {
        memory_mb: 2048,
        ..boot()
    })
    .contains("kind: Namespace"));
}

#[test]
fn the_cluster_keeps_its_state_under_our_own_name() {
    for path in [DATA, KUBECONFIG, GROUND, WORKLOAD] {
        assert!(path.contains("hanzo"), "{path} is not ours");
    }
    assert!(GROUND.starts_with(DATA) && WORKLOAD.starts_with(DATA));
    let argv = server_argv();
    for flag in ["--data-dir", "--write-kubeconfig"] {
        assert!(argv.contains(&flag), "{flag} is not passed: {argv:?}");
    }
    assert!(
        argv.contains(&DATA) && argv.contains(&KUBECONFIG),
        "{argv:?}"
    );
}

#[test]
fn no_manifest_ever_contains_the_key() {
    let k = key();
    let g = ground(8192);
    let w = workload("ghcr.io/hanzoai/cloud@sha256:aa");
    assert!(!g.contains(&k), "the ground leaked the key");
    assert!(!w.contains(&k), "the workload leaked the key");
    assert!(w.contains("secretKeyRef"), "{w}");
    assert!(KEYFILE.starts_with("/dev/shm/"), "{KEYFILE}");
    assert!(KEYFILE_FALLBACK.starts_with("/run/"), "{KEYFILE_FALLBACK}");
    assert!(PULLFILE.starts_with("/dev/shm/"), "{PULLFILE}");
    assert!(
        PULLFILE_FALLBACK.starts_with("/run/"),
        "{PULLFILE_FALLBACK}"
    );
    assert!(CA_CERT_FILE.starts_with("/dev/shm/"), "{CA_CERT_FILE}");
    assert!(
        CA_CERT_FILE_FALLBACK.starts_with("/run/"),
        "{CA_CERT_FILE_FALLBACK}"
    );
    assert!(CA_KEY_FILE.starts_with("/dev/shm/"), "{CA_KEY_FILE}");
    assert!(
        CA_KEY_FILE_FALLBACK.starts_with("/run/"),
        "{CA_KEY_FILE_FALLBACK}"
    );
    assert_eq!(CLOUD, "ghcr.io/hanzoai/cloud:latest");
}

#[test]
fn the_workload_renders_https_nodeport_and_local_ca_env() {
    let y = workload("ghcr.io/hanzoai/cloud@sha256:c10d");
    assert!(y.contains("containerPort: 8080"), "{y}");
    assert!(y.contains("nodePort: 30080"), "{y}");
    assert!(y.contains("containerPort: 8443"), "{y}");
    assert!(y.contains("nodePort: 30443"), "{y}");
    for (k, v) in [
        ("CLOUD_INGRESS_EDGE_ENABLED", "true"),
        ("CLOUD_INGRESS_HTTP_ADDR", ":8081"),
        ("CLOUD_INGRESS_HTTPS_ADDR", ":8443"),
        ("CLOUD_INGRESS_LOCAL_CA", "1"),
        ("CLOUD_INGRESS_LOCAL_CA_CERT", "/var/run/hanzo-ca/ca.crt"),
        ("CLOUD_INGRESS_LOCAL_CA_KEY", "/var/run/hanzo-ca/ca.key"),
    ] {
        let needle = format!("name: {k}\n              value: \"{v}\"");
        assert!(y.contains(&needle), "missing {needle} in:\n{y}");
    }
    assert!(y.contains("secretName: cloud-local-ca"), "{y}");
    assert!(y.contains("mountPath: /var/run/hanzo-ca"), "{y}");
    assert!(y.contains("readOnly: true"), "{y}");
    assert!(y.contains("defaultMode: 288"), "{y}");

    // Both Deployment and Service YAML documents must parse cleanly.
    let deploy_yaml = extract_deployment_yaml(&y).unwrap();
    let svc_yaml = extract_service_yaml(&y).unwrap();
    let _: serde_json::Value = serde_norway::from_str(deploy_yaml).unwrap();
    let _: serde_json::Value = serde_norway::from_str(svc_yaml).unwrap();
}

#[test]
fn the_workload_register_covers_the_image_and_the_manifest() {
    let one = deployed("ghcr.io/hanzoai/cloud@sha256:aa", "kind: Deployment");
    let same = deployed("ghcr.io/hanzoai/cloud@sha256:aa", "kind: Deployment");
    assert_eq!(one.register(), same.register());

    let other_image = deployed("ghcr.io/hanzoai/cloud@sha256:bb", "kind: Deployment");
    assert_ne!(one.register(), other_image.register());

    let other_manifest = deployed("ghcr.io/hanzoai/cloud@sha256:aa", "kind: DaemonSet");
    assert_ne!(one.register(), other_manifest.register());

    assert_eq!(one.events()[1].source, WORKLOAD);
}

#[test]
fn the_at_rest_key_is_outside_the_measurement() {
    let manifest = workload("ghcr.io/hanzoai/cloud@sha256:aa");
    let register = deployed("ghcr.io/hanzoai/cloud@sha256:aa", &manifest).register();
    for _ in 0..2 {
        let _ = (ground(8192), key());
        assert_eq!(
            deployed("ghcr.io/hanzoai/cloud@sha256:aa", &manifest).register(),
            register
        );
    }
}

#[test]
fn the_checkpoint_installs_k3s_for_this_architecture() {
    let cp = checkpoint();
    let args = vm::checkpoint_args(&cp, &install_cmd_for(false, None).unwrap());
    assert_eq!(
        &args[..5],
        ["checkpoint", "create", cp.as_str(), "--allow-net", "--"]
    );
    let cmd = args.last().unwrap();
    assert!(cmd.contains("k3s-io/k3s/releases/latest/download"), "{cmd}");
    assert!(cmd.contains(k3s_asset()), "{cmd}");
    assert!(cmd.contains("chmod +x /usr/local/bin/k3s"), "{cmd}");
    assert!(cmd.contains(k3s_airgap_asset()), "{cmd}");
    assert!(cmd.contains("/var/lib/hanzo/agent/images"), "{cmd}");
    if cfg!(target_arch = "aarch64") {
        assert_eq!(k3s_asset(), "k3s-arm64");
        assert_eq!(k3s_airgap_asset(), "k3s-airgap-images-arm64.tar.zst");
    } else {
        assert_eq!(k3s_asset(), "k3s");
        assert_eq!(k3s_airgap_asset(), "k3s-airgap-images-amd64.tar.zst");
    }
}

#[test]
fn install_cmd_for_enforces_strict_registry() {
    let err = install_cmd_for(true, None).unwrap_err().to_string();
    assert!(err.contains("refusing GitHub k3s download"), "{err}");

    let err = install_cmd_for(
        true,
        Some("https://github.com/k3s-io/k3s/releases/download/v1/k3s"),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("refusing non-Hanzo k3s artifact URL"), "{err}");

    let ok = install_cmd_for(true, Some("https://pkg.hanzo.ai/k3s/v1.31/k3s-arm64")).unwrap();
    assert!(
        ok.contains("https://pkg.hanzo.ai/k3s/v1.31/k3s-arm64"),
        "{ok}"
    );
    assert!(ok.contains("chmod +x /usr/local/bin/k3s"), "{ok}");
}

#[test]
fn host_cached_k3s_checkpoint_mounts_offline_without_allow_net() {
    let home = Path::new("/Users/example");
    let cache_dir = k3s_cache_dir_in(home, image::architecture());
    assert_eq!(
        cache_dir,
        home.join(".hanzo")
            .join("cache")
            .join("k3s")
            .join(image::architecture())
    );

    let plan = k3s_artifacts_for(false, None).unwrap();
    assert!(!plan.custom_url);
    assert!(plan.binary_url.ends_with(k3s_asset()));
    assert_eq!(
        plan.airgap.as_ref().map(|(n, _)| n.as_str()),
        Some(k3s_airgap_asset())
    );

    let install = mounted_install_cmd_for(&plan);
    assert!(!install.contains("curl"), "{install}");
    assert!(
        install.contains("cp /mnt/k3s-cache/k3s /usr/local/bin/k3s"),
        "{install}"
    );
    assert!(install.contains("chmod +x /usr/local/bin/k3s"), "{install}");
    assert!(
        install.contains(&format!(
            "cp /mnt/k3s-cache/{} {DATA}/agent/images/{}",
            k3s_airgap_asset(),
            k3s_airgap_asset()
        )),
        "{install}"
    );

    let cp = checkpoint();
    let opts = vm::CheckpointOptions {
        allow_net: false,
        cpus: Some(4),
        mounts: vec![(cache_dir.clone(), K3S_CACHE_MOUNT.to_string())],
    };
    let args = vm::checkpoint_args_with(&cp, &install, &opts);
    assert!(!args.iter().any(|a| a == "--allow-net"), "{args:?}");
    assert!(args.windows(2).any(|w| w == ["--cpus", "4"]), "{args:?}");
    let expected_mount = format!("{}:{K3S_CACHE_MOUNT}", cache_dir.display());
    assert!(
        args.windows(2)
            .any(|w| w == ["--mount", expected_mount.as_str()]),
        "{args:?}"
    );
}

#[test]
fn k3s_artifacts_for_enforces_strict_registry_and_custom_url() {
    let err = k3s_artifacts_for(true, None).unwrap_err().to_string();
    assert!(err.contains("refusing GitHub k3s download"), "{err}");

    let err = k3s_artifacts_for(
        true,
        Some("https://github.com/k3s-io/k3s/releases/download/v1.31/k3s"),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("refusing non-Hanzo k3s artifact URL"), "{err}");

    let plan = k3s_artifacts_for(true, Some("https://pkg.hanzo.ai/k3s/v1.31/k3s-arm64")).unwrap();
    assert_eq!(plan.binary_url, "https://pkg.hanzo.ai/k3s/v1.31/k3s-arm64");
    assert!(plan.airgap.is_none());
    assert!(plan.custom_url);

    let install = mounted_install_cmd_for(&plan);
    assert_eq!(
        install,
        "cp /mnt/k3s-cache/k3s /usr/local/bin/k3s && chmod +x /usr/local/bin/k3s"
    );
}

#[test]
fn mount_unsupported_error_detection_is_targeted() {
    assert!(is_mount_unsupported_error(
        "checkpoint create failed: error: unexpected argument '--mount' found"
    ));
    assert!(is_mount_unsupported_error(
        "checkpoint create failed: virtiofsd not found on PATH or in ~/.local/bin"
    ));
    assert!(is_mount_unsupported_error(
        "checkpoint create failed: guest does not support directory mounts"
    ));
    assert!(!is_mount_unsupported_error(
        "checkpoint create failed: no space left on device"
    ));
}

#[tokio::test]
async fn host_k3s_downloader_fetches_in_parallel_caches_atomically_and_honors_url_change() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits_conn = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                hits_conn.fetch_add(1, Ordering::SeqCst);
                let body: &[u8] = match path {
                    "/k3s" => b"ELF-k3s-default-binary",
                    "/k3s-custom" => b"ELF-k3s-custom-binary",
                    "/airgap.tar.zst" => b"ZSTD-airgap-images-payload",
                    _ => {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        return;
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
            });
        }
    });

    let cache = tempfile::tempdir().unwrap();
    let http = reqwest::Client::new();
    let plan = K3sArtifacts {
        binary_url: format!("http://{addr}/k3s"),
        airgap: Some((
            "k3s-airgap-images-test.tar.zst".to_string(),
            format!("http://{addr}/airgap.tar.zst"),
        )),
        custom_url: false,
    };

    // 1. Cold cache: downloads both files in parallel cleanly, leaving no .tmp files.
    download_k3s_cache_with(&http, &plan, cache.path())
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        std::fs::read(cache.path().join("k3s")).unwrap(),
        b"ELF-k3s-default-binary"
    );
    assert_eq!(
        std::fs::read(cache.path().join("k3s-airgap-images-test.tar.zst")).unwrap(),
        b"ZSTD-airgap-images-payload"
    );
    for entry in std::fs::read_dir(cache.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp."), "leftover temp file: {name}");
    }

    // 2. Warm cache: skips both downloads completely (zero HTTP hits).
    download_k3s_cache_with(&http, &plan, cache.path())
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 3. Zero-byte cached file is treated as invalid and re-downloaded.
    std::fs::write(cache.path().join("k3s"), b"").unwrap();
    download_k3s_cache_with(&http, &plan, cache.path())
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert_eq!(
        std::fs::read(cache.path().join("k3s")).unwrap(),
        b"ELF-k3s-default-binary"
    );

    // 4. Explicit HANZO_K3S_URL invalidates the previously cached default binary.
    let custom_plan = K3sArtifacts {
        binary_url: format!("http://{addr}/k3s-custom"),
        airgap: None,
        custom_url: true,
    };
    download_k3s_cache_with(&http, &custom_plan, cache.path())
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    assert_eq!(
        std::fs::read(cache.path().join("k3s")).unwrap(),
        b"ELF-k3s-custom-binary"
    );

    server.abort();
}

#[test]
fn a_node_is_ready_when_its_status_says_so() {
    assert!(node_ready(
        "k3s-node   Ready    control-plane   30s   v1.30.0\n"
    ));
    assert!(node_ready(
        "n1   Ready,SchedulingDisabled   worker   1m   v1.30.0\n"
    ));
    assert!(!node_ready(
        "k3s-node   NotReady   control-plane   5s   v1.30.0\n"
    ));
    assert!(!node_ready(""));
}

#[cfg(unix)]
fn group(dir: &Path) -> (i32, i32) {
    use std::os::unix::process::CommandExt;
    let child = dir.join("child");
    let mut leader = Command::new("sh")
        .args([
            "-c",
            &format!("sleep 60 & echo $! > {}; wait", child.display()),
        ])
        .process_group(0)
        .spawn()
        .expect("sh runs");
    let pid = leader.id() as i32;
    std::thread::spawn(move || leader.wait());

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let read = std::fs::read_to_string(&child).ok();
        if let Some(c) = read
            .and_then(|s| s.trim().parse().ok())
            .filter(|c| alive(*c))
        {
            return (pid, c);
        }
        assert!(Instant::now() < deadline, "the group never started");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
#[test]
fn the_pidfile_follows_a_real_process() {
    let dir = tempfile::tempdir().unwrap();
    let (pid, _) = group(dir.path());
    write_pid(dir.path(), SUPERVISOR, pid as u32).unwrap();

    assert_eq!(read_pid(dir.path(), SUPERVISOR), Some(pid));
    assert_eq!(running(dir.path(), SUPERVISOR), Some(pid));
    assert_eq!(read_pid(dir.path(), VM), None);

    assert!(stop(pid, Duration::from_secs(5)));
    assert_eq!(
        running(dir.path(), SUPERVISOR),
        None,
        "stopped is not running"
    );

    clear_pid(dir.path(), SUPERVISOR);
    assert_eq!(read_pid(dir.path(), SUPERVISOR), None);
}

#[cfg(unix)]
#[test]
fn stopping_a_group_leader_takes_its_children() {
    let dir = tempfile::tempdir().unwrap();
    let (leader, child) = group(dir.path());
    assert!(alive(child));

    assert!(stop(leader, Duration::from_secs(5)));

    let deadline = Instant::now() + Duration::from_secs(5);
    while alive(child) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!alive(child), "the hypervisor outlived the vm's group");
}

#[cfg(unix)]
#[test]
fn stopping_what_is_already_gone_succeeds() {
    let mut child = Command::new("true").spawn().unwrap();
    let pid = child.id() as i32;
    child.wait().unwrap();
    assert!(stop(pid, Duration::from_millis(200)));
}

#[test]
fn the_state_file_carries_the_phase() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(read_state(dir.path()), None);
    write_state(dir.path(), "boot");
    assert_eq!(read_state(dir.path()).as_deref(), Some("boot"));

    write_state(dir.path(), "ready");
    wait_ready_state(dir.path()).unwrap();

    write_state(dir.path(), "runtime-ready");
    wait_ready_state(dir.path()).unwrap();

    // `hanzo down` keeps the k3s runtime warm with state="stopped" and Cloud scaled to 0;
    // a subsequent `hanzo up --local` must not hang 300s waiting for state to leave "stopped".
    write_state(dir.path(), "stopped");
    wait_ready_state(dir.path()).unwrap();

    write_state(dir.path(), "cloud-starting");
    wait_ready_state(dir.path()).unwrap();

    write_state(dir.path(), "error: no assets");
    let err = wait_ready_state(dir.path()).unwrap_err();
    assert!(err.to_string().contains("no assets"), "{err}");

    write_state(dir.path(), "down (exit status: 0)");
    assert!(wait_ready_state(dir.path()).is_err());
}

#[cfg(unix)]
#[test]
fn wait_ready_state_for_fails_immediately_when_supervisor_exits_early() {
    let dir = tempfile::tempdir().unwrap();
    write_state(dir.path(), "starting");
    let log_path = dir.path().join("supervisor.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut child = std::process::Command::new("sh")
        .args(["-c", "echo 'error: unexpected argument --cpus' >&2; exit 2"])
        .stderr(std::process::Stdio::from(log))
        .spawn()
        .unwrap();

    let started = Instant::now();
    let err = wait_ready_state_for(dir.path(), Some(&mut child))
        .unwrap_err()
        .to_string();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "must fail immediately instead of hanging 300s (elapsed {:?})",
        started.elapsed()
    );
    assert!(err.contains("exited before ready"), "{err}");
    assert!(err.contains("unexpected argument --cpus"), "{err}");
}

#[test]
fn the_measurement_is_filed_and_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let measurement = json!({"jsonrpc": "2.0", "method": "measurement", "params": launched()});
    let script = format!(
        "{}{}{}{}",
        line(&measurement.to_string()),
        line(r#"{"jsonrpc":"2.0","method":"ready"}"#),
        "read line; ",
        line(r#"{"jsonrpc":"2.0","id":1,"result":{"platform":"none"}}"#),
    );
    let mut rpc = peer(dir.path(), &script);
    let launch = rpc.wait_ready().unwrap();

    let manifest = workload(&boot().cloud);
    record(dir.path(), &mut rpc, launch, &boot().cloud, &manifest).unwrap();
    let _ = rpc.child.wait();

    let m = measured(dir.path()).unwrap();
    assert_eq!(m.launch, launched());
    assert_eq!(
        m.workload.register(),
        deployed(&boot().cloud, &manifest).register()
    );
    assert_eq!(m.hardware.platform, "none");
    assert!(m.hardware.report.is_none());

    let path = measure_path(dir.path());
    let edited = std::fs::read_to_string(&path)
        .unwrap()
        .replace(&m.launch.register().hex(), &"ab".repeat(48));
    std::fs::write(&path, edited).unwrap();
    assert!(measured(dir.path()).is_err());

    std::fs::remove_file(&path).unwrap();
    let e = measured(dir.path()).unwrap_err();
    assert!(e.to_string().contains("is a cluster up?"), "{e}");
}

#[test]
fn the_old_up_spelling_splits_into_service_and_tail() {
    let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(service_argv(v(&["iam"])), ("iam".into(), vec![]));
    assert_eq!(
        service_argv(v(&["cloud", "--", "--port", "1"])),
        ("cloud".into(), v(&["--port", "1"]))
    );
    assert_eq!(service_argv(vec![]), ("cloud".into(), vec![]));
}

#[test]
fn endpoints_surface_direct_cloud_url_when_hanzod_is_unavailable() {
    let kc = Path::new("/home/dev/.hanzo/kube.yml");
    let bash = crate::commands::lifecycle::platform::Shell::Posix("bash".into());
    let with_hanzod = format_endpoints(kc, true, &bash);
    assert!(with_hanzod.contains("export KUBECONFIG=/home/dev/.hanzo/kube.yml"));
    assert!(with_hanzod.contains("http://127.0.0.1:3690  via hanzod → 127.0.0.1:36930"));

    let without_hanzod = format_endpoints(kc, false, &bash);
    assert!(without_hanzod.contains("export KUBECONFIG=/home/dev/.hanzo/kube.yml"));
    assert!(without_hanzod.contains("http://127.0.0.1:36930"));
    assert!(without_hanzod.contains("http://127.0.0.1:3690 requires hanzod"));
    assert!(without_hanzod.contains("hanzo upgrade hanzod"));
}

/// cli#109: the endpoints block printed `export KUBECONFIG=` to every shell —
/// a syntax error in PowerShell, cmd and nu, and not fish's own form. It is
/// spelled for the shell that is there, and in words when that is not known.
#[test]
fn endpoints_spell_kubeconfig_for_the_shell_that_is_there() {
    use crate::commands::lifecycle::platform::Shell;
    let kc = Path::new("/home/dev/.hanzo/kube.yml");
    let fish = format_endpoints(kc, true, &Shell::Fish);
    assert!(
        fish.contains("set -gx KUBECONFIG /home/dev/.hanzo/kube.yml"),
        "{fish}"
    );
    assert!(!fish.contains("export "), "{fish}");
    let ps = format_endpoints(kc, true, &Shell::Pwsh);
    assert!(
        ps.contains("$env:KUBECONFIG = '/home/dev/.hanzo/kube.yml'"),
        "{ps}"
    );
    let unknown = format_endpoints(kc, true, &Shell::Unknown);
    assert!(
        unknown.contains("set the environment variable KUBECONFIG to /home/dev/.hanzo/kube.yml"),
        "{unknown}"
    );
}

#[test]
fn extract_deployment_yaml_isolates_cloud_deployment() {
    // OSS-pure image ref in unit test
    let manifest = workload("ghcr.io/hanzoai/cloud@sha256:abc");
    let deploy = extract_deployment_yaml(&manifest).unwrap();
    assert!(deploy.contains("kind: Deployment"), "{deploy}");
    assert!(!deploy.contains("kind: Service"), "{deploy}");
    let svc = extract_service_yaml(&manifest).unwrap();
    assert!(svc.contains("kind: Service"), "{svc}");
    assert!(svc.contains("nodePort: 30080"), "{svc}");
    assert!(!svc.contains("kind: Deployment"), "{svc}");
}

#[test]
fn has_workload_overrides_detects_changed_flags() {
    let base = Boot {
        cpus: 4,
        memory_mb: 4096,
        disk_mb: 32768,
        cloud: CLOUD.to_string(),
        staged: None,
        iam_issuer: None,
        ai_base_url: None,
        strict_registry: false,
        local: None,
    };
    assert!(!has_workload_overrides(&base));
    assert!(has_workload_overrides(&Boot {
        local: Some("/x/image".into()),
        ..base.clone()
    }));
    assert!(has_workload_overrides(&Boot {
        cloud: "ghcr.io/hanzoai/cloud:v8.5.1453".into(),
        ..base.clone()
    }));
    assert!(has_workload_overrides(&Boot {
        staged: Some("fanclub".into()),
        ..base
    }));
}

/// `hanzo down` scales the Deployment to zero, and Kubernetes then leaves
/// `spec.replicas` out of the Scale document. That is a stopped Deployment, which
/// `hanzo up` scales back to one on the image it names. Read as "no Deployment" it
/// was redeployed with the default image, over a local build.
#[test]
fn a_deployment_scaled_to_zero_is_still_a_deployment() {
    assert_eq!(scale_replicas(&json!({"kind": "Scale", "spec": {}})), 0);
    assert_eq!(
        scale_replicas(&json!({"kind": "Scale", "spec": {"replicas": 0}})),
        0
    );
    assert_eq!(
        scale_replicas(&json!({"kind": "Scale", "spec": {"replicas": 1}})),
        1
    );
}

#[test]
fn every_kind_the_cli_writes_has_its_api_path() {
    let at = |api: &str, kind: &str, ns: &str, name: &str| {
        resource_url("https://127.0.0.1:6443", api, kind, ns, name).unwrap()
    };
    assert_eq!(
        at("v1", "ServiceAccount", "hanzo", "cloud"),
        "https://127.0.0.1:6443/api/v1/namespaces/hanzo/serviceaccounts/cloud"
    );
    assert_eq!(
        at(
            "rbac.authorization.k8s.io/v1",
            "ClusterRole",
            "",
            "hanzo-cloud"
        ),
        "https://127.0.0.1:6443/apis/rbac.authorization.k8s.io/v1/clusterroles/hanzo-cloud"
    );
    assert_eq!(
        at("rbac.authorization.k8s.io/v1", "RoleBinding", "hanzo-build", "cloud"),
        "https://127.0.0.1:6443/apis/rbac.authorization.k8s.io/v1/namespaces/hanzo-build/rolebindings/cloud"
    );
    // Every document of the ground is one of them.
    for doc in ground(8192).split("\n---\n") {
        let v: serde_json::Value = serde_norway::from_str(doc).unwrap();
        let s = |p: &str| v.pointer(p).and_then(|x| x.as_str()).unwrap_or("");
        if s("/kind") != "Namespace" {
            at(
                s("/apiVersion"),
                s("/kind"),
                s("/metadata/namespace"),
                s("/metadata/name"),
            );
        }
    }
    assert!(resource_url("https://x", "v1", "Secret", "hanzo", "cloud").is_err());
    assert!(resource_url("https://x", "v1", "ServiceAccount", "", "cloud").is_err());
}

#[test]
fn cloud_readiness_requires_current_rollout_and_nonzero_replicas() {
    let mut v = json!({
        "metadata": {"generation": 2},
        "spec": {"replicas": 1},
        "status": {
            "observedGeneration": 1,
            "replicas": 1,
            "updatedReplicas": 1,
            "readyReplicas": 1,
            "availableReplicas": 1
        }
    });
    assert!(!cloud_deployment_ready(&v));
    v["status"]["observedGeneration"] = json!(2);
    assert!(cloud_deployment_ready(&v));
    v["status"]["updatedReplicas"] = json!(0);
    assert!(!cloud_deployment_ready(&v));
    v["status"]["updatedReplicas"] = json!(1);
    v["status"]["readyReplicas"] = json!(0);
    assert!(!cloud_deployment_ready(&v));
    v["status"]["readyReplicas"] = json!(1);
    v["status"]["availableReplicas"] = json!(0);
    assert!(!cloud_deployment_ready(&v));
    v["status"]["availableReplicas"] = json!(1);
    v["status"]["replicas"] = json!(2);
    assert!(
        !cloud_deployment_ready(&v),
        "stale terminating replica must wait"
    );
    v["status"]["replicas"] = json!(1);
    v["spec"]["replicas"] = json!(0);
    assert!(!cloud_deployment_ready(&v));
}

#[test]
fn strict_registry_is_a_workload_override_on_warm_runtime() {
    let mut b = boot();
    b.cloud = CLOUD.into();
    assert!(!has_workload_overrides(&b));
    b.strict_registry = true;
    assert!(has_workload_overrides(&b));
}

/// Fresh boots start from the immutable `k3s-<ver>-airgap` checkpoint; once
/// `hanzo stop` has saved `k3s-<ver>-state.ext4`, `hanzo start` and `hanzo up`
/// boot from that state checkpoint and clamp `--disk-size` up if the saved
/// ext4 image was previously grown beyond the CLI flag's default.
#[test]
fn run_args_selects_saved_state_checkpoint_when_present_and_clamps_disk() {
    let vm_home = tempfile::tempdir().unwrap();
    let fresh = run_args_in(&boot(), vm_home.path());
    assert_eq!(
        fresh.last().map(String::as_str),
        Some(checkpoint().as_str())
    );
    assert!(fresh.windows(2).any(|w| w == ["--disk-size", "16384"]));

    let state_path = persist::checkpoint_file(vm_home.path(), &persist::state_checkpoint());
    std::fs::create_dir_all(state_path.parent().unwrap()).unwrap();
    let f = std::fs::File::create(&state_path).unwrap();
    // Simulate a 48 GiB saved runtime state image while `boot().disk_mb` is 16384.
    f.set_len(48 * 1024 * 1024 * 1024).unwrap();
    drop(f);

    assert!(persist::has_state_checkpoint_in(vm_home.path()));
    let resumed = run_args_in(&boot(), vm_home.path());
    assert_eq!(
        resumed.last().map(String::as_str),
        Some(persist::state_checkpoint().as_str())
    );
    assert!(
        resumed.windows(2).any(|w| w == ["--disk-size", "49152"]),
        "disk-size must never shrink below saved checkpoint image: {resumed:?}"
    );

    // `hanzo reset` deletes the saved runtime state checkpoint while leaving
    // the base airgap checkpoint intact.
    let airgap_path = persist::checkpoint_file(vm_home.path(), &checkpoint());
    std::fs::write(&airgap_path, b"base-airgap").unwrap();
    assert!(persist::delete_state_checkpoint_in(vm_home.path()));
    assert!(!persist::has_state_checkpoint_in(vm_home.path()));
    assert!(airgap_path.is_file(), "base airgap checkpoint stays cached");
    assert_eq!(
        run_args_in(&boot(), vm_home.path())
            .last()
            .map(String::as_str),
        Some(checkpoint().as_str())
    );
}

/// Resuming after `hanzo stop` or `hanzo down` preserves a `hanzo.local/*`
/// build (even when flags like `--staged` change) and never falls back to a
/// published image unless the caller explicitly names `--cloud` or `--strict-registry`.
#[test]
fn resuming_preserves_local_image_and_bound_pvc_size() {
    let mut b = boot();
    b.cloud = CLOUD.into();
    let local_ref = "hanzo.local/hanzo-inc/cloud:0123456789abcdef";

    // Default resume (`hanzo start` / `hanzo up`) keeps the local image.
    assert_eq!(
        persist::preserved_cluster_image(&b, Some(local_ref)),
        Some(local_ref)
    );
    // Changing non-image workload env (`--staged`) still keeps the local image!
    let with_staged = Boot {
        staged: Some("fanclub".into()),
        ..b.clone()
    };
    assert_eq!(
        persist::preserved_cluster_image(&with_staged, Some(local_ref)),
        Some(local_ref)
    );
    // Explicit `--cloud` replaces the image.
    let explicit_cloud = Boot {
        cloud: "ghcr.io/hanzoai/cloud:v8.5.1473".into(),
        ..b.clone()
    };
    assert_eq!(
        persist::preserved_cluster_image(&explicit_cloud, Some(local_ref)),
        None
    );
    // `--strict-registry` refuses non-Hanzo refs while keeping `oci.hanzo.ai`.
    let strict = Boot {
        strict_registry: true,
        ..b
    };
    assert_eq!(
        persist::preserved_cluster_image(&strict, Some(local_ref)),
        None
    );
    assert_eq!(
        persist::preserved_cluster_image(&strict, Some("oci.hanzo.ai/hanzoai/cloud@sha256:aa")),
        Some("oci.hanzo.ai/hanzoai/cloud@sha256:aa")
    );

    // Resumed `GROUND` preserves the bound PVC's immutable storage request.
    let saved_ground = ground(8192);
    assert_eq!(persist::existing_claim_mb(&saved_ground), Some(8192));
}

#[test]
fn k3s_server_loop_sets_oom_protection_and_honors_quiesce_sentinel() {
    let loop_sh = server_loop_script();
    assert!(loop_sh.contains("/proc/self/oom_score_adj"), "{loop_sh}");
    assert!(loop_sh.contains("-900"), "{loop_sh}");
    assert!(loop_sh.contains("GOGC=50"), "{loop_sh}");
    assert!(loop_sh.contains("/run/hanzo-quiesce"), "{loop_sh}");
    assert!(loop_sh.contains(DATA), "{loop_sh}");
    assert!(loop_sh.contains(KUBECONFIG), "{loop_sh}");

    let quiesce = persist::QUIESCE_GUEST_SCRIPT;
    let touch_pos = quiesce
        .find("touch /run/hanzo-quiesce")
        .expect("touch sentinel");
    let kill_pos = quiesce.find("pkill -TERM -x k3s").expect("kill k3s");
    let rm_pos = quiesce
        .find("rm -f /run/hanzo-quiesce")
        .expect("clean sentinel");
    let sync_pos = quiesce.rfind("sync").expect("final sync");
    assert!(
        touch_pos < kill_pos && kill_pos < rm_pos && rm_pos < sync_pos,
        "sentinel must precede k3s stop and be removed before checkpoint sync:\n{quiesce}"
    );
}

#[test]
fn stop_and_save_in_rescues_instance_rootfs_when_checkpoint_clone_hits_enospc() {
    let dir = tempfile::tempdir().unwrap();
    let vm_home = tempfile::tempdir().unwrap();

    // 1st request (`exec` quiesce) succeeds; 2nd request (`checkpoint`) fails with ENOSPC.
    let script = "\
        IFS= read -r _exec_line; \
        printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"stdout\":\"\",\"stderr\":\"\",\"exit_code\":0}}\\n'; \
        IFS= read -r _cp_line; \
        printf '{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32000,\"message\":\"checkpoint clone failed: No space left on device\"}}\\n'";
    let mut rpc = peer(dir.path(), script);
    let vm_pid = rpc.child.id();

    let inst_dir = vm_home.path().join("instances").join(vm_pid.to_string());
    std::fs::create_dir_all(&inst_dir).unwrap();
    let payload = b"ext4-live-state-with-local-image-and-sqlite";
    std::fs::write(inst_dir.join("rootfs.ext4"), payload).unwrap();

    let mut steps = Vec::new();
    let saved = persist::stop_and_save_in(&mut rpc, vm_home.path(), true, &mut |s| {
        steps.push(s.to_string());
    })
    .unwrap();

    assert_eq!(saved.as_deref(), Some(persist::state_checkpoint().as_str()));
    assert!(
        !inst_dir.exists(),
        "instance directory must be swept after stop_and_save_in"
    );
    let ckpt = persist::checkpoint_file(vm_home.path(), &persist::state_checkpoint());
    assert_eq!(std::fs::read(&ckpt).unwrap(), payload);
    assert!(steps.iter().any(|s| s.contains("draining workloads")));
    assert!(steps
        .iter()
        .any(|s| s.contains("saving runtime checkpoint")));
}

#[test]
fn workload_mounts_1gi_memory_dev_shm() {
    let y = workload("ghcr.io/hanzoai/cloud@sha256:c10d");
    assert!(
        y.contains("- name: shm\n              mountPath: /dev/shm"),
        "cloud container must mount /dev/shm:\n{y}"
    );
    assert!(
        y.contains("- name: shm\n          emptyDir:\n            medium: Memory\n            sizeLimit: 1Gi"),
        "cloud pod must back /dev/shm with a 1Gi Memory emptyDir:\n{y}"
    );
}

#[test]
fn workload_passes_through_dev_oauth_and_ai_env_vars() {
    let env_map = std::collections::HashMap::from([
        ("GITHUB_CLIENT_ID", "gh-dev-id"),
        ("GITHUB_CLIENT_SECRET", "gh-dev-secret"),
        ("GOOGLE_CLIENT_ID", "goog-dev-id"),
        ("GOOGLE_CLIENT_SECRET", "goog-dev-secret"),
        ("HANZO_API_KEY", "hk-local-dev"),
        ("OPENAI_API_KEY", "sk-openai-dev"),
        ("ANTHROPIC_API_KEY", "sk-ant-dev"),
        ("AI_BASE_URL", "http://127.0.0.1:11434/v1"),
    ]);
    let b = Boot {
        cpus: 4,
        memory_mb: 4096,
        disk_mb: 16384,
        cloud: CLOUD.to_string(),
        staged: None,
        iam_issuer: None,
        ai_base_url: None,
        strict_registry: false,
        local: None,
    };
    let y =
        super::manifest::workload_for_with_env(&b, |k| env_map.get(k).map(|v| (*v).to_string()))
            .unwrap();
    for (k, v) in [
        ("GITHUB_CLIENT_ID", "gh-dev-id"),
        ("GITHUB_CLIENT_SECRET", "gh-dev-secret"),
        ("GOOGLE_CLIENT_ID", "goog-dev-id"),
        ("GOOGLE_CLIENT_SECRET", "goog-dev-secret"),
        ("HANZO_API_KEY", "hk-local-dev"),
        ("OPENAI_API_KEY", "sk-openai-dev"),
        ("ANTHROPIC_API_KEY", "sk-ant-dev"),
        ("CLOUD_AI_BASE_URL", "http://127.0.0.1:11434/v1"),
    ] {
        let needle = format!("- name: {k}\n              value: \"{v}\"");
        assert!(y.contains(&needle), "missing {k} in manifest:\n{y}");
    }
    assert!(super::manifest::has_dev_env_passthrough(|k| env_map
        .get(k)
        .map(|v| (*v).to_string())));
    assert!(!super::manifest::has_dev_env_passthrough(|_| None));
}

#[test]
fn warm_down_then_up_with_local_image_unblocks_and_scales_back_to_one() {
    // Simulates `make down && make up`:
    // 1. `hanzo down` keeps the k3s supervisor warm and writes state="stopped".
    let dir = tempfile::tempdir().unwrap();
    write_state(dir.path(), "stopped");
    // 2. `hanzo up --local` (or `hanzo up --cloud hanzo.local/...`) sees the warm
    //    supervisor and calls `wait_ready_state`, which must return Ok immediately.
    wait_ready_state(dir.path()).unwrap();
    // 3. The rendered manifest for the new local image restores replicas: 1, sets
    //    imagePullPolicy: Never, and mounts 1Gi /dev/shm.
    let local_boot = Boot {
        cpus: 4,
        memory_mb: 4096,
        disk_mb: 16384,
        cloud: "hanzo.local/hanzo-inc/cloud:b31ce429f78ced94".to_string(),
        staged: None,
        iam_issuer: None,
        ai_base_url: None,
        strict_registry: false,
        local: Some("/tmp/bin/local/image".to_string()),
    };
    let y = super::manifest::workload_for_with_env(&local_boot, |_| None).unwrap();
    assert!(y.contains("replicas: 1"), "{y}");
    assert!(
        y.contains("image: hanzo.local/hanzo-inc/cloud:b31ce429f78ced94"),
        "{y}"
    );
    assert!(y.contains("imagePullPolicy: Never"), "{y}");
    assert!(y.contains("mountPath: /dev/shm"), "{y}");
}

#[tokio::test]
async fn fetch_dev_oauth_from_kms_hydrates_missing_keys_and_respects_shell_overrides() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("");
            let authed = req
                .lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: bearer test-tok"));
            let org_ok = req
                .lines()
                .any(|l| l.eq_ignore_ascii_case("x-org-id: hanzo"));
            let (status, body) = if !authed || !org_ok {
                (
                    "401 Unauthorized",
                    r#"{"error":"unauthorized"}"#.to_string(),
                )
            } else if path == "/v1/kms/secrets/local-dev/GITHUB_CLIENT_ID?env=dev" {
                ("200 OK", r#"{"value":"Iv23kms-gh-id"}"#.to_string())
            } else if path == "/v1/kms/secrets/local-dev/GITHUB_CLIENT_SECRET?env=dev" {
                ("404 Not Found", r#"{"error":"not found"}"#.to_string())
            } else if path == "/v1/kms/secrets/local-dev/GITHUB_CLIENT_SECRET?env=prod" {
                (
                    "200 OK",
                    r#"{"value":"kms-gh-secret-default-env"}"#.to_string(),
                )
            } else if path == "/v1/kms/secrets/local-dev/GITHUB_APP_ID?env=dev" {
                ("200 OK", r#"{"value":"6048323"}"#.to_string())
            } else {
                ("404 Not Found", r#"{"error":"not found"}"#.to_string())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let http = reqwest::Client::new();
    let api = format!("http://{addr}");
    // Shell already sets GOOGLE_CLIENT_ID -> must NOT be overwritten or fetched.
    let fetched = super::manifest::fetch_dev_oauth_from_kms_at(&http, &api, "test-tok", |k| {
        if k == "GOOGLE_CLIENT_ID" {
            Some("shell-google-id".into())
        } else {
            None
        }
    })
    .await;

    assert_eq!(
        fetched.get("GITHUB_CLIENT_ID").map(String::as_str),
        Some("Iv23kms-gh-id")
    );
    assert_eq!(
        fetched.get("GITHUB_CLIENT_SECRET").map(String::as_str),
        Some("kms-gh-secret-default-env")
    );
    assert_eq!(
        fetched.get("GITHUB_APP_ID").map(String::as_str),
        Some("6048323")
    );
    assert!(!fetched.contains_key("GOOGLE_CLIENT_ID"));

    // Fail-open when token is rejected (401).
    let unauthed =
        super::manifest::fetch_dev_oauth_from_kms_at(&http, &api, "bad-tok", |_| None).await;
    assert!(unauthed.is_empty());

    srv.abort();
}

#[test]
fn workload_defaults_public_localhost_oauth_ids_only_when_secret_present() {
    let b = Boot {
        cpus: 4,
        memory_mb: 4096,
        disk_mb: 16384,
        cloud: CLOUD.to_string(),
        staged: None,
        iam_issuer: None,
        ai_base_url: None,
        strict_registry: false,
        local: None,
    };
    // Without secrets, NO public dev OAuth IDs are injected.
    let none = super::manifest::workload_for_with_env(&b, |_| None).unwrap();
    assert!(!none.contains("GITHUB_CLIENT_ID"), "{none}");
    assert!(!none.contains("GOOGLE_CLIENT_ID"), "{none}");
    assert!(!none.contains("GITHUB_APP_ID"), "{none}");

    // With secrets only, public localhost IDs and App ID default cleanly.
    let with_secrets = super::manifest::workload_for_with_env(&b, |k| match k {
        "GITHUB_CLIENT_SECRET" => Some("secret-gh".into()),
        "GOOGLE_CLIENT_SECRET" => Some("secret-goog".into()),
        _ => None,
    })
    .unwrap();
    assert!(
        with_secrets.contains(super::manifest::DEFAULT_DEV_GITHUB_CLIENT_ID),
        "{with_secrets}"
    );
    assert!(
        with_secrets.contains(super::manifest::DEFAULT_DEV_GITHUB_APP_ID),
        "{with_secrets}"
    );
    assert!(
        with_secrets.contains(super::manifest::DEFAULT_DEV_GOOGLE_CLIENT_ID),
        "{with_secrets}"
    );
}

#[test]
fn rollout_progress_formats_pulling_and_readyz_states() {
    let ev = serde_json::json!({
        "items": [{
            "lastTimestamp": "2026-12-03T21:12:00Z",
            "reason": "Pulling",
            "message": "Pulling image \"ghcr.io/hanzoai/cloud@sha256:1629a6dc\""
        }]
    });
    let summary = super::kube::latest_event_summary(&ev);
    assert_eq!(summary.as_deref(), Some("pulling ghcr.io/hanzoai/cloud"));

    let creating_pod = serde_json::json!({
        "status": {
            "phase": "Pending",
            "containerStatuses": [{"state": {"waiting": {"reason": "ContainerCreating"}}}]
        }
    });
    assert_eq!(
        super::kube::format_pod_progress(&creating_pod, summary.as_deref()),
        "pulling ghcr.io/hanzoai/cloud"
    );

    let running_pod = serde_json::json!({
        "status": {
            "phase": "Running",
            "containerStatuses": [{"ready": false, "state": {"running": {"startedAt": "2026-12-03T21:14:00Z"}}}]
        }
    });
    assert_eq!(
        super::kube::format_pod_progress(&running_pod, None),
        "running, waiting for /readyz"
    );
}

#[test]
fn read_guest_kubeconfig_retries_and_falls_back_or_explains_missing_file() {
    use super::GuestRead;
    use std::time::Duration;

    // 1. Primary path appears on a subsequent attempt after transient -32000 error.
    let mut attempts = 0usize;
    let yaml = read_guest_kubeconfig_with(
        |path| {
            attempts += 1;
            if path == KUBECONFIG && attempts >= 3 {
                GuestRead::Ok(b"apiVersion: v1\nclusters: []\n".to_vec())
            } else {
                GuestRead::Err(anyhow::anyhow!(
                    r#"read_file: {{"code":-32000,"message":"no such guest file: {path}"}}"#
                ))
            }
        },
        Duration::from_secs(1),
        Duration::from_millis(1),
    )
    .expect("should succeed once kubeconfig appears");
    assert!(yaml.contains("apiVersion: v1"));

    // 2. Falls back to /etc/rancher/k3s/k3s.yaml when /etc/hanzo/kubeconfig is absent.
    let yaml = read_guest_kubeconfig_with(
        |path| {
            if path == super::KUBECONFIG_FALLBACK {
                GuestRead::Ok(b"apiVersion: v1\nkind: Config\n".to_vec())
            } else {
                GuestRead::Err(anyhow::anyhow!("no such guest file: {path}"))
            }
        },
        Duration::from_millis(20),
        Duration::from_millis(1),
    )
    .expect("should fall back to default k3s kubeconfig");
    assert!(yaml.contains("kind: Config"));

    // 3. Actionable remediation when neither file appears before the deadline.
    let err = read_guest_kubeconfig_with(
        |path| GuestRead::Err(anyhow::anyhow!("no such guest file: {path}")),
        Duration::from_millis(5),
        Duration::from_millis(1),
    )
    .expect_err("must fail when kubeconfig never appears");
    let msg = format!("{err:#}");
    assert!(msg.contains(KUBECONFIG), "{msg}");
    assert!(msg.contains(super::KUBECONFIG_FALLBACK), "{msg}");
    assert!(msg.contains("hanzo doctor"), "{msg}");
    assert!(msg.contains("hanzo reset && hanzo up"), "{msg}");

    // 4. Bails immediately when the VM exits.
    let err = read_guest_kubeconfig_with(
        |_path| GuestRead::VmExited("exit status: 1".to_string()),
        Duration::from_secs(10),
        Duration::from_millis(1),
    )
    .expect_err("must bail immediately on VM exit");
    let msg = format!("{err:#}");
    assert!(msg.contains("local VM exited"), "{msg}");
    assert!(msg.contains("hanzo doctor"), "{msg}");
}
