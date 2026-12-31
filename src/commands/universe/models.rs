//! `hanzo universe models` — pure-Rust `/v1/models` catalog + streaming
//! `/v1/chat/completions` smoke verifier (replaces `scripts/verify-models.sh`).

use anyhow::{bail, Result};
use clap::Args;
use colored::*;
use serde::Serialize;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use crate::commands::product::Seam;
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

#[derive(Args, Debug, Clone)]
pub struct ModelsArgs {
    /// API base URL (defaults to `https://api.hanzo.ai/v1`)
    #[arg(long, env = "HANZO_API_BASE", default_value = "https://api.hanzo.ai/v1")]
    pub api: String,
    /// Bearer token (defaults to `$HANZO_E2E_TOKEN`, `$HANZO_API_KEY`, or signed-in IAM token)
    #[arg(long, env = "HANZO_E2E_TOKEN")]
    pub token: Option<String>,
    /// Comma-separated model IDs to probe (defaults to house Zen/Enso + catalog expansion set)
    #[arg(long, value_delimiter = ',')]
    pub models: Option<Vec<String>>,
    /// Per-request streaming timeout in seconds
    #[arg(long, default_value_t = 30)]
    pub timeout: u64,
    /// Fail non-zero if any probed model fails
    #[arg(long)]
    pub strict: bool,
    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

const DEFAULT_HOUSE_MODELS: &[&str] = &[
    "zen5-mini",
    "zen5-flash",
    "zen5",
    "zen5-pro",
    "zen5-max",
    "zen5-ultra",
    "zen5-coder",
    "zen5-nano",
    "enso",
];

#[derive(Debug, Clone, Serialize)]
pub struct ModelProbeRow {
    pub model: String,
    pub listed: String,
    pub http_status: u16,
    pub passed: bool,
    pub latency_ms: u128,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelsReport {
    pub api: String,
    pub catalog_status: u16,
    pub catalog_count: usize,
    pub passed: usize,
    pub failed: usize,
    pub rows: Vec<ModelProbeRow>,
}

pub async fn run(cfg: &mut Config, args: ModelsArgs) -> Result<()> {
    let token = resolve_token(cfg, args.token.as_deref()).await?;
    let api = args.api.trim_end_matches('/').to_string();
    let targets: Vec<String> = args.models.unwrap_or_else(|| {
        DEFAULT_HOUSE_MODELS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(args.timeout))
        .build()?;

    let (catalog_status, listed_ids) = fetch_catalog(&client, &api, &token).await;

    let mut rows = Vec::with_capacity(targets.len());
    for model in &targets {
        let listed = if catalog_status == 200 {
            if listed_ids.contains(model) {
                "yes".to_string()
            } else {
                "no".to_string()
            }
        } else {
            "?".to_string()
        };
        let row = probe_model(&client, &api, &token, model, listed, args.timeout).await;
        rows.push(row);
    }

    let passed = rows.iter().filter(|r| r.passed).count();
    let failed = rows.len() - passed;
    let report = ModelsReport {
        api,
        catalog_status,
        catalog_count: listed_ids.len(),
        passed,
        failed,
        rows,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "==> GET {}/models (HTTP {}, {} ids served)\n",
            report.api, report.catalog_status, report.catalog_count
        );
        println!(
            "{:<22} {:<7} {:<6} {:<6} {:<8} NOTE",
            "MODEL", "LISTED", "HTTP", "PROBE", "MS"
        );
        println!("{}", "-".repeat(78));
        for r in &report.rows {
            let verdict = if r.passed {
                "PASS".green().bold()
            } else {
                "FAIL".red().bold()
            };
            let code = if r.http_status == 0 {
                "—".to_string()
            } else {
                r.http_status.to_string()
            };
            println!(
                "{:<22} {:<7} {:<6} {} {:<8} {}",
                r.model, r.listed, code, verdict, r.latency_ms, r.note
            );
        }
        println!(
            "\nResult: {}/{} passed (PASS = HTTP 200 + non-empty streamed content)",
            report.passed,
            report.rows.len()
        );
    }

    if args.strict && report.failed > 0 {
        bail!("{} model probe(s) failed", report.failed);
    }
    Ok(())
}

async fn resolve_token(cfg: &mut Config, explicit: Option<&str>) -> Result<String> {
    if let Some(t) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(t.to_string());
    }
    if let Ok(k) = std::env::var("HANZO_API_KEY") {
        if !k.trim().is_empty() {
            return Ok(k.trim().to_string());
        }
    }
    if let Ok(seam) = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await {
        if !seam.token.trim().is_empty() {
            return Ok(seam.token);
        }
    }
    bail!("no bearer token found — pass `--token`, set `HANZO_E2E_TOKEN`, or run `hanzo login`")
}

async fn fetch_catalog(
    client: &reqwest::Client,
    api: &str,
    token: &str,
) -> (u16, BTreeSet<String>) {
    let url = format!("{api}/models");
    let Ok(resp) = client
        .get(&url)
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
    else {
        return (0, BTreeSet::new());
    };
    let status = resp.status().as_u16();
    if status != 200 {
        return (status, BTreeSet::new());
    }
    let body = resp.text().await.unwrap_or_default();
    let ids = parse_catalog_ids(&body);
    (status, ids)
}

pub(crate) fn parse_catalog_ids(body: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(arr) = v.get("data").and_then(|d| d.as_array()) {
            for item in arr {
                if let Some(id) = item.get("id").and_then(|i| i.as_str()) {
                    set.insert(id.to_string());
                }
            }
        }
    }
    set
}

async fn probe_model(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    model: &str,
    listed: String,
    timeout_secs: u64,
) -> ModelProbeRow {
    let started = Instant::now();
    let body = serde_json::json!({
        "model": model,
        "messages": [{"role": "user", "content": "Say OK"}],
        "max_tokens": 12,
        "stream": true,
    });
    let resp = client
        .post(format!("{api}/chat/completions"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&body)
        .send()
        .await;
    let latency_ms = started.elapsed().as_millis();
    match resp {
        Ok(r) => {
            let status = r.status().as_u16();
            let raw = r.text().await.unwrap_or_default();
            let content = extract_stream_or_json_content(&raw);
            if status == 200 && !content.is_empty() {
                let preview: String = content.replace('\n', " ").chars().take(24).collect();
                ModelProbeRow {
                    model: model.to_string(),
                    listed,
                    http_status: status,
                    passed: true,
                    latency_ms,
                    note: preview,
                }
            } else if status == 200 {
                ModelProbeRow {
                    model: model.to_string(),
                    listed,
                    http_status: status,
                    passed: false,
                    latency_ms,
                    note: "200 but empty stream".to_string(),
                }
            } else {
                let err_msg = extract_error_message(&raw);
                let note = if err_msg.is_empty() {
                    format!("HTTP {status}")
                } else {
                    format!("HTTP {status} {err_msg}")
                };
                ModelProbeRow {
                    model: model.to_string(),
                    listed,
                    http_status: status,
                    passed: false,
                    latency_ms,
                    note,
                }
            }
        }
        Err(e) => {
            let note = if e.is_timeout() {
                format!("timeout >{timeout_secs}s")
            } else {
                format!("error: {e}")
            };
            ModelProbeRow {
                model: model.to_string(),
                listed,
                http_status: 0,
                passed: false,
                latency_ms,
                note,
            }
        }
    }
}

pub(crate) fn extract_stream_or_json_content(raw: &str) -> String {
    let mut out = String::new();
    for line in raw.lines() {
        let Some(payload) = line.strip_prefix("data: ") else {
            continue;
        };
        let payload = payload.trim();
        if payload == "[DONE]" || payload.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) {
            if let Some(s) = v
                .pointer("/choices/0/delta/content")
                .or_else(|| v.pointer("/choices/0/message/content"))
                .and_then(|c| c.as_str())
            {
                out.push_str(s);
            }
        }
    }
    if out.is_empty() {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
            if let Some(s) = v
                .pointer("/choices/0/message/content")
                .and_then(|c| c.as_str())
            {
                out.push_str(s);
            }
        }
    }
    out
}

fn extract_error_message(raw: &str) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(s) = v
            .pointer("/error/message")
            .or_else(|| v.get("error"))
            .and_then(|e| e.as_str())
        {
            return s.chars().take(40).collect();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sse_deltas_and_non_stream_json() {
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"O\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"K\"}}]}\n\ndata: [DONE]\n";
        assert_eq!(extract_stream_or_json_content(sse), "OK");

        let plain = r#"{"choices":[{"message":{"content":"OK!"}}]}"#;
        assert_eq!(extract_stream_or_json_content(plain), "OK!");

        let catalog = r#"{"data":[{"id":"zen5"},{"id":"enso"}]}"#;
        let ids = parse_catalog_ids(catalog);
        assert!(ids.contains("zen5") && ids.contains("enso"));
    }
}
