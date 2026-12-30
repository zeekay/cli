use super::*;

#[test]
fn detects_single_and_polyglot_targets_without_container() {
    let dir = tempfile::tempdir().unwrap();
    assert!(detect_targets(dir.path()).is_empty());

    std::fs::write(dir.path().join("Dockerfile"), "FROM scratch\n").unwrap();
    assert!(
        detect_targets(dir.path()).is_empty(),
        "Dockerfile alone must not trigger native detection without container flags"
    );

    std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname=\"x\"\n").unwrap();
    assert_eq!(detect_targets(dir.path()), vec![TargetKind::Rust]);

    std::fs::write(dir.path().join("go.mod"), "module example.com/x\n").unwrap();
    std::fs::write(dir.path().join("CMakeLists.txt"), "cmake_minimum_required(VERSION 3.20)\n")
        .unwrap();
    std::fs::write(dir.path().join("package.json"), "{}\n").unwrap();
    std::fs::write(dir.path().join("pyproject.toml"), "[project]\nname=\"x\"\n").unwrap();
    let zips = dir.path().join("ZIPs");
    std::fs::create_dir_all(&zips).unwrap();
    std::fs::write(
        zips.join("zip-0001-test.md"),
        "---\nzip: 1\nstatus: Draft\n---\n",
    )
    .unwrap();

    assert_eq!(
        detect_targets(dir.path()),
        vec![
            TargetKind::Rust,
            TargetKind::Go,
            TargetKind::Cpp,
            TargetKind::TypeScript,
            TargetKind::Python,
            TargetKind::SpecCorpus,
        ]
    );
}

#[test]
fn strict_native_rejects_jest_and_playwright_and_allows_bun() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("package.json");

    std::fs::write(
        &pkg,
        r#"{"name":"clean","scripts":{"test":"bun test"},"devDependencies":{"typescript":"^5.6.0"}}"#,
    )
    .unwrap();
    assert!(check_strict_native_deps(&pkg).unwrap().is_empty());

    std::fs::write(
        &pkg,
        r#"{
            "name":"legacy",
            "scripts":{"test":"jest --runInBand"},
            "devDependencies":{
                "jest":"^29.0.0",
                "ts-jest":"^29.0.0",
                "@swc/jest":"^0.2.0",
                "playwright":"^1.45.0",
                "puppeteer":"^22.0.0"
            }
        }"#,
    )
    .unwrap();
    let found = check_strict_native_deps(&pkg).unwrap();
    for dep in ["jest", "ts-jest", "@swc/jest", "playwright", "puppeteer"] {
        assert!(found.iter().any(|v| v == dep), "missing {dep} in {found:?}");
    }
}

#[test]
fn pure_rust_spec_validator_accepts_valid_corpus_and_catches_all_defects() {
    // Valid ZIPs corpus
    let valid = tempfile::tempdir().unwrap();
    let zips = valid.path().join("ZIPs");
    std::fs::create_dir_all(&zips).unwrap();
    std::fs::write(
        zips.join("zip-0000-meta.md"),
        "---\nzip: 0000\ntitle: Meta\nstatus: Living\n---\n# ZIP-0\n",
    )
    .unwrap();
    std::fs::write(
        zips.join("zip-0004-game.md"),
        "---\nzip: 4\ntitle: Game\nstatus: Draft\nrequires: [0, LP-100]\n---\n# ZIP-4\n",
    )
    .unwrap();
    let ok_report = validate_spec_corpus(valid.path()).unwrap();
    assert_eq!(ok_report.validated, 2);
    assert!(ok_report.errors.is_empty(), "{:?}", ok_report.errors);

    // Defective HIPs corpus: missing frontmatter, duplicate ID, filename mismatch, bad status, broken requires
    let bad = tempfile::tempdir().unwrap();
    let hips = bad.path().join("HIPs");
    std::fs::create_dir_all(&hips).unwrap();
    std::fs::write(
        hips.join("hip-0001-ok.md"),
        "---\nhip: 0001\nstatus: Final\n---\n",
    )
    .unwrap();
    std::fs::write(hips.join("hip-0002-nofm.md"), "# No frontmatter\n").unwrap();
    std::fs::write(
        hips.join("hip-0003-mismatch.md"),
        "---\nhip: 0001\nstatus: MadeUpStatus\nrequires: HIP-9999\n---\n",
    )
    .unwrap();

    let bad_report = validate_spec_corpus(bad.path()).unwrap();
    assert_eq!(bad_report.validated, 3);
    let joined = bad_report.errors.join("\n");
    assert!(joined.contains("missing or unclosed YAML frontmatter"), "{joined}");
    assert!(joined.contains("does not match filename ID 3"), "{joined}");
    assert!(joined.contains("duplicate `hip` ID 1"), "{joined}");
    assert!(joined.contains("invalid status `MadeUpStatus`"), "{joined}");
    assert!(joined.contains("broken `requires:` reference `HIP-9999`"), "{joined}");
}

#[test]
fn go_toolchain_prefers_go1271_then_falls_back_to_go() {
    let (name, path) = resolve_go_toolchain_from(
        Some(PathBuf::from("/usr/local/bin/go1.27.1")),
        Some(PathBuf::from("/opt/homebrew/bin/go")),
    )
    .unwrap();
    assert_eq!(name, "go1.27.1");
    assert_eq!(path, PathBuf::from("/usr/local/bin/go1.27.1"));

    let (name, path) =
        resolve_go_toolchain_from(None, Some(PathBuf::from("/opt/homebrew/bin/go"))).unwrap();
    assert_eq!(name, "go");
    assert_eq!(path, PathBuf::from("/opt/homebrew/bin/go"));

    assert!(resolve_go_toolchain_from(None, None).is_err());
}

#[test]
fn receipt_serializes_required_json_fields() {
    let receipt = NativeRunReceipt {
        kind: "build".to_string(),
        toolchain: "cargo+sccache".to_string(),
        target: TargetKind::Rust.as_str().to_string(),
        ok: true,
        duration_ms: 420,
        peak_rss_kib: Some(32768),
        git_sha: Some("88dc2dead62b".to_string()),
        exit_code: 0,
        artifact_sha256: Some("abc123".to_string()),
        summary: Some("hanzo sha256:abc123".to_string()),
        results: Vec::new(),
    };
    let v: serde_json::Value = serde_json::to_value(&receipt).unwrap();
    assert_eq!(v["kind"], "build");
    assert_eq!(v["toolchain"], "cargo+sccache");
    assert_eq!(v["target"], "rust");
    assert_eq!(v["ok"], true);
    assert_eq!(v["duration_ms"], 420);
    assert_eq!(v["peak_rss_kib"], 32768);
    assert_eq!(v["git_sha"], "88dc2dead62b");
    assert_eq!(v["exit_code"], 0);
    assert_eq!(v["artifact_sha256"], "abc123");
    assert!(v.get("results").is_none());
}
