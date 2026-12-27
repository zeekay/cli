use super::*;

#[test]
fn fresh_stale_expired_and_permissions_work() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = DxCache::at(tmp.path().join("dx"));
    let key = DxCache::scope_key("gpu_list", "hanzo", "backend=cuda");
    assert_eq!(key.len(), 64);
    assert_ne!(key, DxCache::scope_key("gpu_list", "other", "backend=cuda"));

    let val = serde_json::json!({"gpus": [{"id": "dgx:0"}]});
    cache
        .put_at(
            &key,
            &val,
            Duration::from_secs(30),
            Duration::from_secs(3600),
            1_000,
        )
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(cache.entry_path(&key)), 0o600);
        assert_eq!(mode(tmp.path().join("dx")), 0o700);
    }

    assert_eq!(
        cache.get_at::<serde_json::Value>(&key, 1_020),
        CacheLookup::Fresh {
            value: val.clone(),
            age_secs: 20,
        }
    );
    assert_eq!(
        cache.get_at::<serde_json::Value>(&key, 1_120),
        CacheLookup::Stale {
            value: val,
            age_secs: 120,
        }
    );
    assert_eq!(
        cache.get_at::<serde_json::Value>(&key, 5_000),
        CacheLookup::Miss
    );

    cache.invalidate(&key);
    assert_eq!(
        cache.get_at::<serde_json::Value>(&key, 1_010),
        CacheLookup::Miss
    );
}

#[test]
fn corrupt_entry_misses_and_transient_classifier_is_strict() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = DxCache::at(tmp.path().join("dx"));
    let key = DxCache::scope_key("whoami", "hanzo", "hanzo/z");
    std::fs::create_dir_all(tmp.path().join("dx")).unwrap();
    std::fs::write(cache.entry_path(&key), b"{bad").unwrap();
    assert_eq!(cache.get::<serde_json::Value>(&key), CacheLookup::Miss);

    let mk = |status| -> anyhow::Error {
        crate::commands::product::HttpStatusError {
            path: "/v1/gpus".into(),
            status,
            detail: "upstream".into(),
            hint: None,
        }
        .into()
    };
    for s in [408, 429, 500, 502, 503, 504] {
        assert!(is_transient_error(&mk(s)), "HTTP {s} should be transient");
    }
    for s in [400, 401, 403, 404] {
        assert!(
            !is_transient_error(&mk(s)),
            "HTTP {s} must never be transient"
        );
    }
    assert_eq!(transient_status_label(&mk(502)), "502");
    assert_eq!(transient_status_label(&mk(504)), "504");
    assert!(is_transient_error(&anyhow::anyhow!(
        "http://127.0.0.1:8000/v1/gpus: error sending request for url"
    )));
    assert_eq!(format_age(0), "0s");
    assert_eq!(format_age(45), "45s");
    assert_eq!(format_age(125), "2m");
    assert_eq!(format_age(7200), "2h");
    assert_eq!(format_age(172_800), "2d");
}

#[test]
fn concurrent_puts_are_lock_safe_and_never_corrupt() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("dx");
    let key = DxCache::scope_key("gpu_list", "hanzo", "concurrent");
    let mut handles = Vec::new();
    for i in 0..8u64 {
        let d = dir.clone();
        let k = key.clone();
        handles.push(std::thread::spawn(move || {
            let c = DxCache::at(d);
            c.put(
                &k,
                &serde_json::json!({"worker": i}),
                DEFAULT_FRESH_TTL,
                DEFAULT_STALE_TTL,
            )
            .unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let cache = DxCache::at(dir);
    let hit = cache.get::<serde_json::Value>(&key).into_any();
    assert!(
        hit.is_some(),
        "final entry must parse cleanly after concurrent writes"
    );
}
