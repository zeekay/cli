//! `hanzo universe health` — pure-Rust async parallel read-only production health
//! & negative auth gate verifier (replaces `scripts/health.sh`).

use anyhow::{bail, Result};
use clap::Args;
use colored::*;
use serde::Serialize;
use std::time::{Duration, Instant};

#[derive(Args, Debug, Clone)]
pub struct HealthArgs {
    /// Per-probe HTTP timeout in seconds
    #[arg(long, default_value_t = 15)]
    pub timeout: u64,
    /// Emit structured JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum ProbeKind {
    Status2xx3xx,
    JsonContains(&'static str),
    AuthReject(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub struct HealthProbe {
    pub section: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub kind: ProbeKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub section: String,
    pub name: String,
    pub url: String,
    pub ok: bool,
    pub status: u16,
    pub latency_ms: u128,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    pub passed: usize,
    pub failed: usize,
    pub total: usize,
    pub ok: bool,
    pub results: Vec<ProbeResult>,
}

pub const DEFAULT_PROBES: &[HealthProbe] = &[
    // Core Control Plane & Canonical APIs
    HealthProbe {
        section: "Core Control Plane & Canonical APIs",
        name: "API Platform",
        url: "https://api.hanzo.ai/v1/platform/health",
        kind: ProbeKind::JsonContains("\"status\":\"ok\""),
    },
    HealthProbe {
        section: "Core Control Plane & Canonical APIs",
        name: "API Cloud",
        url: "https://api.hanzo.ai/v1/health",
        kind: ProbeKind::JsonContains("\"status\":\"ok\""),
    },
    HealthProbe {
        section: "Core Control Plane & Canonical APIs",
        name: "IAM OIDC",
        url: "https://hanzo.ai/.well-known/openid-configuration",
        kind: ProbeKind::JsonContains("\"authorization_endpoint\""),
    },
    HealthProbe {
        section: "Core Control Plane & Canonical APIs",
        name: "KMS",
        url: "https://kms.hanzo.ai/v1/kms/health",
        kind: ProbeKind::JsonContains("\"ready\":true"),
    },
    HealthProbe {
        section: "Core Control Plane & Canonical APIs",
        name: "Hanzo Factory",
        url: "https://git.hanzo.ai/v1/version",
        kind: ProbeKind::JsonContains("\"version\""),
    },
    HealthProbe {
        section: "Core Control Plane & Canonical APIs",
        name: "O11y API",
        url: "https://api.hanzo.ai/v1/o11y/health",
        kind: ProbeKind::JsonContains("\"status\":\"ok\""),
    },
    // Public Web Surfaces
    HealthProbe {
        section: "Public Web Surfaces",
        name: "hanzo.ai",
        url: "https://hanzo.ai",
        kind: ProbeKind::Status2xx3xx,
    },
    HealthProbe {
        section: "Public Web Surfaces",
        name: "hanzo.id",
        url: "https://hanzo.id",
        kind: ProbeKind::Status2xx3xx,
    },
    HealthProbe {
        section: "Public Web Surfaces",
        name: "app.hanzo.ai",
        url: "https://app.hanzo.ai",
        kind: ProbeKind::Status2xx3xx,
    },
    HealthProbe {
        section: "Public Web Surfaces",
        name: "cloud.hanzo.ai",
        url: "https://cloud.hanzo.ai",
        kind: ProbeKind::Status2xx3xx,
    },
    HealthProbe {
        section: "Public Web Surfaces",
        name: "cd.hanzo.ai",
        url: "https://cd.hanzo.ai",
        kind: ProbeKind::Status2xx3xx,
    },
    HealthProbe {
        section: "Public Web Surfaces",
        name: "o11y.hanzo.ai",
        url: "https://o11y.hanzo.ai/healthz",
        kind: ProbeKind::Status2xx3xx,
    },
    HealthProbe {
        section: "Public Web Surfaces",
        name: "hanzo.app",
        url: "https://hanzo.app",
        kind: ProbeKind::Status2xx3xx,
    },
    HealthProbe {
        section: "Public Web Surfaces",
        name: "hanzo.bot",
        url: "https://hanzo.bot",
        kind: ProbeKind::Status2xx3xx,
    },
    // Negative Auth Gates (Bad Token -> 401/403)
    HealthProbe {
        section: "Negative Auth Gates (Bad Token -> 401/403)",
        name: "IAM userinfo",
        url: "https://hanzo.ai/v1/iam/oauth/userinfo",
        kind: ProbeKind::AuthReject("Bearer invalid-health-probe"),
    },
    HealthProbe {
        section: "Negative Auth Gates (Bad Token -> 401/403)",
        name: "KMS secrets",
        url: "https://kms.hanzo.ai/v1/kms/secrets",
        kind: ProbeKind::AuthReject("Bearer invalid-health-probe"),
    },
    HealthProbe {
        section: "Negative Auth Gates (Bad Token -> 401/403)",
        name: "Git user",
        url: "https://git.hanzo.ai/v1/user",
        kind: ProbeKind::AuthReject("token invalid-health-probe"),
    },
    HealthProbe {
        section: "Negative Auth Gates (Bad Token -> 401/403)",
        name: "O11y traces",
        url: "https://api.hanzo.ai/v1/o11y/traces",
        kind: ProbeKind::AuthReject("Bearer invalid-health-probe"),
    },
];

pub async fn run(args: HealthArgs) -> Result<()> {
    let report = check_probes(DEFAULT_PROBES, Duration::from_secs(args.timeout)).await?;
    print_report(&report, args.json)?;
    if !report.ok {
        bail!(
            "universe health check failed: {}/{} passed",
            report.passed,
            report.total
        );
    }
    Ok(())
}

pub async fn check_probes(probes: &[HealthProbe], timeout: Duration) -> Result<HealthReport> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let mut handles = Vec::with_capacity(probes.len());
    for &probe in probes {
        let client = client.clone();
        handles.push(tokio::spawn(async move {
            run_single_probe(&client, probe).await
        }));
    }

    let mut results = Vec::with_capacity(probes.len());
    for h in handles {
        results.push(h.await?);
    }

    let passed = results.iter().filter(|r| r.ok).count();
    let total = results.len();
    let failed = total - passed;
    Ok(HealthReport {
        passed,
        failed,
        total,
        ok: failed == 0,
        results,
    })
}

async fn run_single_probe(client: &reqwest::Client, probe: HealthProbe) -> ProbeResult {
    let started = Instant::now();
    let mut req = client.get(probe.url);
    if let ProbeKind::AuthReject(hdr) = probe.kind {
        req = req.header("Authorization", hdr);
    }
    let resp = req.send().await;
    let latency_ms = started.elapsed().as_millis();
    match resp {
        Ok(r) => {
            let status = r.status().as_u16();
            let body = r.text().await.unwrap_or_default();
            let (ok, detail) = evaluate_response(probe.kind, status, &body);
            ProbeResult {
                section: probe.section.to_string(),
                name: probe.name.to_string(),
                url: probe.url.to_string(),
                ok,
                status,
                latency_ms,
                detail,
            }
        }
        Err(e) => ProbeResult {
            section: probe.section.to_string(),
            name: probe.name.to_string(),
            url: probe.url.to_string(),
            ok: false,
            status: 0,
            latency_ms,
            detail: format!("request error: {e}"),
        },
    }
}

pub(crate) fn evaluate_response(kind: ProbeKind, status: u16, body: &str) -> (bool, String) {
    match kind {
        ProbeKind::Status2xx3xx => {
            if (200..400).contains(&status) {
                (true, format!("HTTP {status}"))
            } else {
                (false, format!("HTTP {status}, want 2xx/3xx"))
            }
        }
        ProbeKind::JsonContains(needle) => {
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            if status == 200 && (body.contains(needle) || compact.contains(needle)) {
                (true, format!("HTTP {status}"))
            } else {
                (false, format!("HTTP {status}, missing {needle}"))
            }
        }
        ProbeKind::AuthReject(_) => {
            if status == 401 || status == 403 {
                (true, format!("HTTP {status} rejected"))
            } else {
                (false, format!("HTTP {status}, want 401/403"))
            }
        }
    }
}

pub fn print_report(report: &HealthReport, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    println!("=== Hanzo Universe Production Health Check ===");
    let mut current_section = "";
    for r in &report.results {
        if r.section != current_section {
            current_section = &r.section;
            println!("\n-- {current_section} --");
        }
        let verdict = if r.ok {
            "OK  ".green().bold()
        } else {
            "FAIL".red().bold()
        };
        println!(
            "  {:<24} {} ({}, {}ms)",
            r.name, verdict, r.detail, r.latency_ms
        );
    }
    println!("\n=== Result: {}/{} passed ===", report.passed, report.total);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_response_handles_all_probe_kinds() {
        assert!(evaluate_response(ProbeKind::Status2xx3xx, 200, "").0);
        assert!(evaluate_response(ProbeKind::Status2xx3xx, 302, "").0);
        assert!(!evaluate_response(ProbeKind::Status2xx3xx, 502, "").0);

        assert!(
            evaluate_response(
                ProbeKind::JsonContains("\"status\":\"ok\""),
                200,
                r#"{"status": "ok"}"#
            )
            .0
        );
        assert!(
            !evaluate_response(
                ProbeKind::JsonContains("\"status\":\"ok\""),
                200,
                r#"{"status": "degraded"}"#
            )
            .0
        );

        assert!(evaluate_response(ProbeKind::AuthReject("Bearer bad"), 401, "").0);
        assert!(evaluate_response(ProbeKind::AuthReject("Bearer bad"), 403, "").0);
        assert!(!evaluate_response(ProbeKind::AuthReject("Bearer bad"), 200, "").0);
    }
}
