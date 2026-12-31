//! `hanzo engine` & `hanzo pull` — pull, list, and serve local AI models on this machine.
//!
//! Model weights live in the standard Hugging Face Hub cache (`$HF_HOME/hub` or
//! `~/.cache/huggingface/hub`) so `hanzo-engine` (`hf-hub`), `vllm`, and `transformers`
//! all share one copy on disk with zero re-downloading.

use anyhow::{anyhow, bail, Context, Result};
use colored::*;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::commands::launch;
use crate::config::Config;

#[path = "engine_hanzod.rs"]
mod hanzod;
#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) use hanzod::{hanzod_http_call, render_status, resolve_hanzod_socket_in};
pub use hanzod::{load, status, swap, unload, Swap};

/// Resolve the engine binary. NOT `hanzo` on PATH — that is THIS CLI; the engine
/// ships as `hanzo-engine` (or point `HANZO_ENGINE_BIN` at a build of it).
fn engine_bin() -> Option<PathBuf> {
    launch::resolve("HANZO_ENGINE_BIN", &["hanzo-engine"])
}

/// Canonical model registry metadata aligned with `hanzoai/models`.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalModelSpec {
    pub id: &'static str,
    pub family: &'static str,
    pub picker_group: &'static str,
    pub architecture: &'static str,
    pub revision: &'static str,
    pub checksum: Option<&'static str>,
    pub hf_repo: Option<&'static str>,
    pub license: &'static str,
    pub capabilities: &'static [&'static str],
    pub context_length: u32,
    pub backend_compatibility: &'static [&'static str],
    pub availability: &'static str,
    pub deprecated: bool,
    pub hidden_in_picker: bool,
}

#[cfg_attr(not(test), allow(dead_code))]
pub const CANONICAL_FAMILIES: &[&str] = &["Enso", "Kai", "Zen"];

#[cfg_attr(not(test), allow(dead_code))]
pub const CANONICAL_MODELS: &[CanonicalModelSpec] = &[
    // 1. Enso
    CanonicalModelSpec {
        id: "enso",
        family: "Enso",
        picker_group: "intelligence",
        architecture: "Adaptive-Router",
        revision: "v1",
        checksum: None,
        hf_repo: None,
        license: "Hanzo-API",
        capabilities: &["chat", "code", "vision", "media", "routing"],
        context_length: 262_144,
        backend_compatibility: &["hanzo-gateway", "openai-compatible"],
        availability: "remote",
        deprecated: false,
        hidden_in_picker: false,
    },
    // 2. Kai
    CanonicalModelSpec {
        id: "kai",
        family: "Kai",
        picker_group: "intelligence",
        architecture: "Encoder-PerOption-Scorer",
        revision: "v1",
        checksum: None,
        hf_repo: Some("hanzoai/kai-1"),
        license: "Hanzo-API",
        capabilities: &["decision", "choice", "noul", "score"],
        context_length: 65_536,
        backend_compatibility: &["hanzo-gateway", "hanzo-decisions"],
        availability: "remote",
        deprecated: false,
        hidden_in_picker: false,
    },
    // 3. Zen · Flagship (35B-A3B)
    CanonicalModelSpec {
        id: "zen7",
        family: "Zen",
        picker_group: "zen-flagship",
        architecture: "MoE-35B-A3B",
        revision: "main",
        checksum: None,
        hf_repo: Some("zenlm/zen7-35b-a3b"),
        license: "Apache-2.0",
        capabilities: &["chat", "code", "reasoning", "tool-use", "vision"],
        context_length: 262_144,
        backend_compatibility: &[
            "hanzo-engine",
            "mlx",
            "gguf",
            "hanzo-gateway",
            "openai-compatible",
        ],
        availability: "downloadable",
        deprecated: false,
        hidden_in_picker: false,
    },
    CanonicalModelSpec {
        id: "zen7-coder",
        family: "Zen",
        picker_group: "zen-flagship",
        architecture: "MoE-35B-A3B",
        revision: "main",
        checksum: None,
        hf_repo: Some("zenlm/zen7-coder-35b-a3b-nvfp4"),
        license: "Apache-2.0",
        capabilities: &["chat", "code", "agentic-engineering", "tool-use"],
        context_length: 262_144,
        backend_compatibility: &[
            "hanzo-engine",
            "mlx",
            "vllm",
            "hanzo-gateway",
            "openai-compatible",
        ],
        availability: "downloadable",
        deprecated: false,
        hidden_in_picker: false,
    },
    CanonicalModelSpec {
        id: "zen7-cyber",
        family: "Zen",
        picker_group: "zen-flagship",
        architecture: "MoE-35B-A3B",
        revision: "main",
        checksum: None,
        hf_repo: Some("zenlm/zen7-cyber-35b-a3b-nvfp4"),
        license: "Apache-2.0",
        capabilities: &["chat", "code", "security", "reasoning"],
        context_length: 262_144,
        backend_compatibility: &[
            "hanzo-engine",
            "mlx",
            "vllm",
            "hanzo-gateway",
            "openai-compatible",
        ],
        availability: "downloadable",
        deprecated: false,
        hidden_in_picker: false,
    },
    CanonicalModelSpec {
        id: "zen7-mini",
        family: "Zen",
        picker_group: "zen-flagship",
        architecture: "MoE-35B-A3B",
        revision: "main",
        checksum: None,
        hf_repo: Some("zenlm/zen7-mini-35b-a3b-GGUF"),
        license: "Apache-2.0",
        capabilities: &["chat", "code", "local", "fast"],
        context_length: 262_144,
        backend_compatibility: &["hanzo-engine", "gguf", "hanzo-gateway", "openai-compatible"],
        availability: "downloadable",
        deprecated: false,
        hidden_in_picker: false,
    },
    // 4. Zen · Edge (Zen 6 Nano 2B/4B/9B)
    CanonicalModelSpec {
        id: "zen6-nano-2b",
        family: "Zen",
        picker_group: "zen-edge",
        architecture: "Dense-2B",
        revision: "main",
        checksum: None,
        hf_repo: Some("zenlm/zen6-nano-2b"),
        license: "Apache-2.0",
        capabilities: &["chat", "code", "local", "edge"],
        context_length: 128_000,
        backend_compatibility: &["hanzo-engine", "mlx", "gguf", "ollama", "hanzod"],
        availability: "downloadable",
        deprecated: false,
        hidden_in_picker: false,
    },
    CanonicalModelSpec {
        id: "zen6-nano-4b",
        family: "Zen",
        picker_group: "zen-edge",
        architecture: "Dense-4B",
        revision: "main",
        checksum: None,
        hf_repo: Some("zenlm/zen6-nano-4b"),
        license: "Apache-2.0",
        capabilities: &["chat", "code", "local", "edge"],
        context_length: 128_000,
        backend_compatibility: &["hanzo-engine", "mlx", "gguf", "ollama", "hanzod"],
        availability: "downloadable",
        deprecated: false,
        hidden_in_picker: false,
    },
    CanonicalModelSpec {
        id: "zen6-nano-9b",
        family: "Zen",
        picker_group: "zen-edge",
        architecture: "Dense-9B",
        revision: "main",
        checksum: None,
        hf_repo: Some("zenlm/zen6-nano-9b"),
        license: "Apache-2.0",
        capabilities: &["chat", "code", "reasoning", "local", "edge"],
        context_length: 128_000,
        backend_compatibility: &["hanzo-engine", "mlx", "gguf", "ollama", "hanzod"],
        availability: "downloadable",
        deprecated: false,
        hidden_in_picker: false,
    },
    // 5. Pinned historical Zen 6 flagships (hidden from default pickers; never substituted)
    CanonicalModelSpec {
        id: "zen6",
        family: "Zen",
        picker_group: "zen-flagship",
        architecture: "MoE-Zen6",
        revision: "pinned-zen6",
        checksum: None,
        hf_repo: Some("zenlm/zen6"),
        license: "Apache-2.0",
        capabilities: &["chat", "code", "reasoning"],
        context_length: 262_144,
        backend_compatibility: &["hanzo-gateway", "openai-compatible"],
        availability: "remote",
        deprecated: true,
        hidden_in_picker: true,
    },
    CanonicalModelSpec {
        id: "zen6-max",
        family: "Zen",
        picker_group: "zen-flagship",
        architecture: "MoE-Zen6-Max",
        revision: "pinned-zen6-max",
        checksum: None,
        hf_repo: Some("zenlm/zen6-max"),
        license: "Apache-2.0",
        capabilities: &["chat", "code", "vision", "reasoning"],
        context_length: 262_144,
        backend_compatibility: &["hanzo-gateway", "openai-compatible"],
        availability: "remote",
        deprecated: true,
        hidden_in_picker: true,
    },
    CanonicalModelSpec {
        id: "zen6-coder",
        family: "Zen",
        picker_group: "zen-flagship",
        architecture: "MoE-Zen6-Coder",
        revision: "pinned-zen6-coder",
        checksum: None,
        hf_repo: Some("zenlm/zen6-coder"),
        license: "Apache-2.0",
        capabilities: &["chat", "code"],
        context_length: 262_144,
        backend_compatibility: &["hanzo-gateway", "openai-compatible"],
        availability: "remote",
        deprecated: true,
        hidden_in_picker: true,
    },
    CanonicalModelSpec {
        id: "zen6-flash",
        family: "Zen",
        picker_group: "zen-flagship",
        architecture: "Dense-Zen6-Flash",
        revision: "pinned-zen6-flash",
        checksum: None,
        hf_repo: Some("zenlm/zen6-flash"),
        license: "Apache-2.0",
        capabilities: &["chat", "code"],
        context_length: 128_000,
        backend_compatibility: &["hanzo-gateway", "openai-compatible"],
        availability: "remote",
        deprecated: true,
        hidden_in_picker: true,
    },
];

#[cfg_attr(not(test), allow(dead_code))]
pub fn picker_models() -> Vec<&'static CanonicalModelSpec> {
    CANONICAL_MODELS
        .iter()
        .filter(|m| !m.hidden_in_picker && !m.deprecated)
        .collect()
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn resolve_canonical_model(input: &str) -> Option<&'static CanonicalModelSpec> {
    let want = input.trim().to_ascii_lowercase();
    CANONICAL_MODELS.iter().find(|m| m.id == want)
}

/// Resolve friendly short names to canonical Hugging Face model IDs while leaving
/// any explicit `org/model` or local path untouched.
/// Pinned historical Zen 6 flagship IDs strictly map to their own `zenlm/zen6*` repos
/// and NEVER silently substitute Zen 7 weights.
pub fn resolve_model_id(input: &str) -> &str {
    match input.trim() {
        "zen7" => "zenlm/zen7-35b-a3b",
        "zen7-coder" | "zen-coder" => "zenlm/zen7-coder-35b-a3b-nvfp4",
        "zen7-cyber" => "zenlm/zen7-cyber-35b-a3b-nvfp4",
        "zen7-mini" => "zenlm/zen7-mini-35b-a3b-GGUF",
        "zen6-nano" | "zen6-nano-4b" => "zenlm/zen6-nano-4b",
        "zen6-nano-2b" => "zenlm/zen6-nano-2b",
        "zen6-nano-9b" => "zenlm/zen6-nano-9b",
        "zen6" => "zenlm/zen6",
        "zen6-max" => "zenlm/zen6-max",
        "zen6-coder" => "zenlm/zen6-coder",
        "zen6-flash" => "zenlm/zen6-flash",
        "zen-nano" | "zen-nano-0.6b" => "zenlm/zen-nano-0.6b",
        "zen-embedding" | "zen-embedding-0.6b" => "zenlm/zen-embedding-0.6B-GGUF",
        "kai" | "kai-1" => "hanzoai/kai-1",
        "kai-agent" | "kai-1-agent" => "hanzoai/kai-1-agent",
        "zen5-coder" | "zen5-coder-32b" => "hanzoai/zen5-coder-32b",
        other => other,
    }
}

/// One Hugging Face download: a repo and the files to fetch (empty = whole repo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetch {
    pub repo: &'static str,
    pub include: Vec<&'static str>,
}

/// How a local alias is downloaded and served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPlan {
    pub fetches: Vec<Fetch>,
    /// GGUF weights live in `fetches[0]`; tokenizer and chat template in `fetches[1]`.
    pub gguf: Option<Gguf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gguf {
    /// Weight files in `fetches[0]`, backbone first, then the shared PLE shard.
    pub files: Vec<&'static str>,
}

const ZEN7_GGUF_REPO: &str = "zenlm/zen7-35b-a3b-GGUF";
const ZEN7_BASE_REPO: &str = "zenlm/zen7-35b-a3b";
const ZEN7_PLE: &str = "Zen7-35B-A3B-PLE-Q8_0.gguf";
const ZEN7_TOKENIZER: &[&str] = &[
    "tokenizer-compat/tokenizer.json",
    "tokenizer-compat/chat_template.jinja",
];

/// Plan for `zen7` and `zen7:<variant>`. `zen7` alone picks MLX 4-bit on Apple Silicon
/// and GGUF Q4_K_M elsewhere; variants are `mlx-{2,3,4,6,8}bit` and
/// `gguf-{q2_k,q3_k_m,q4_k_m,q6_k,q8_0}`.
pub fn local_plan(input: &str, apple_silicon: bool) -> Option<LocalPlan> {
    let want = input.trim().to_ascii_lowercase();
    match want.as_str() {
        "zen7-coder" | "zen-coder" if apple_silicon => {
            return Some(LocalPlan {
                fetches: vec![Fetch {
                    repo: "zenlm/zen7-coder-35b-a3b-mlx-4bit",
                    include: Vec::new(),
                }],
                gguf: None,
            });
        }
        "zen7-coder" | "zen-coder" | "zen7-coder:nvfp4" => {
            return Some(LocalPlan {
                fetches: vec![Fetch {
                    repo: "zenlm/zen7-coder-35b-a3b-nvfp4",
                    include: Vec::new(),
                }],
                gguf: None,
            });
        }
        "zen7-coder:mlx-4bit" => {
            return Some(LocalPlan {
                fetches: vec![Fetch {
                    repo: "zenlm/zen7-coder-35b-a3b-mlx-4bit",
                    include: Vec::new(),
                }],
                gguf: None,
            });
        }
        "zen7-cyber" if apple_silicon => {
            return Some(LocalPlan {
                fetches: vec![Fetch {
                    repo: "zenlm/zen7-cyber-35b-a3b-mlx-4bit",
                    include: Vec::new(),
                }],
                gguf: None,
            });
        }
        "zen7-cyber" | "zen7-cyber:nvfp4" => {
            return Some(LocalPlan {
                fetches: vec![Fetch {
                    repo: "zenlm/zen7-cyber-35b-a3b-nvfp4",
                    include: Vec::new(),
                }],
                gguf: None,
            });
        }
        "zen7-cyber:mlx-4bit" => {
            return Some(LocalPlan {
                fetches: vec![Fetch {
                    repo: "zenlm/zen7-cyber-35b-a3b-mlx-4bit",
                    include: Vec::new(),
                }],
                gguf: None,
            });
        }
        "zen7:nvfp4" => {
            return Some(LocalPlan {
                fetches: vec![Fetch {
                    repo: "zenlm/zen7-35b-a3b-nvfp4",
                    include: Vec::new(),
                }],
                gguf: None,
            });
        }
        _ => {}
    }
    let variant = match want.as_str() {
        "zen7" if apple_silicon => "mlx-4bit",
        "zen7" => "gguf-q4_k_m",
        other => other.strip_prefix("zen7:")?,
    };
    if let Some(bits) = variant.strip_prefix("mlx-") {
        let repo = match bits {
            "3bit" => "zenlm/zen7-35b-a3b-mlx-3bit",
            "4bit" => "zenlm/zen7-35b-a3b-mlx-4bit",
            "6bit" => "zenlm/zen7-35b-a3b-mlx-6bit",
            "8bit" => "zenlm/zen7-35b-a3b-mlx-8bit",
            _ => return None,
        };
        return Some(LocalPlan {
            fetches: vec![Fetch {
                repo,
                include: Vec::new(),
            }],
            gguf: None,
        });
    }
    let quant = match variant.strip_prefix("gguf-")? {
        "q2_k" => "Zen7-35B-A3B-Q2_K.gguf",
        "q3_k_m" => "Zen7-35B-A3B-Q3_K_M.gguf",
        "q4_k_m" => "Zen7-35B-A3B-Q4_K_M.gguf",
        "q6_k" => "Zen7-35B-A3B-Q6_K.gguf",
        "q8_0" => "Zen7-35B-A3B-Q8_0.gguf",
        _ => return None,
    };
    Some(LocalPlan {
        fetches: vec![
            Fetch {
                repo: ZEN7_GGUF_REPO,
                include: vec![quant, ZEN7_PLE],
            },
            Fetch {
                repo: ZEN7_BASE_REPO,
                include: ZEN7_TOKENIZER.to_vec(),
            },
        ],
        gguf: Some(Gguf {
            files: vec![quant, ZEN7_PLE],
        }),
    })
}

fn on_apple_silicon() -> bool {
    cfg!(all(target_os = "macos", target_arch = "aarch64"))
}

/// Does `path` match an include pattern (exact, or a trailing `*` prefix)?
fn included(include: &[&str], path: &str) -> bool {
    include.is_empty()
        || include.iter().any(|p| match p.strip_suffix('*') {
            Some(prefix) => path.starts_with(prefix),
            None => *p == path,
        })
}

/// Engine argv for a GGUF plan, mirroring the production Zen 7 launch.
fn gguf_argv(
    weights: &Path,
    tokenizer: &Path,
    files: &[&str],
    passthrough: &[String],
) -> Vec<String> {
    let mut argv = vec!["serve".to_string()];
    argv.extend(passthrough.iter().cloned());
    argv.extend([
        "-c".into(),
        tokenizer
            .join("tokenizer-compat/chat_template.jinja")
            .display()
            .to_string(),
        "text".into(),
        "--format".into(),
        "gguf".into(),
        "-m".into(),
        weights.display().to_string(),
        "-f".into(),
        files.join(";"),
        "-t".into(),
        tokenizer
            .join("tokenizer-compat/tokenizer.json")
            .display()
            .to_string(),
    ]);
    argv
}

/// Locate the local Hugging Face Hub cache directory (`$HF_HUB_CACHE`, `$HF_HOME/hub`,
/// or `~/.cache/huggingface/hub`).
pub fn hf_hub_dir() -> PathBuf {
    if let Ok(d) = std::env::var("HF_HUB_CACHE") {
        if !d.trim().is_empty() {
            return PathBuf::from(d);
        }
    }
    if let Ok(d) = std::env::var("HF_HOME") {
        if !d.trim().is_empty() {
            return PathBuf::from(d).join("hub");
        }
    }
    dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(".cache")
        .join("huggingface")
        .join("hub")
}

/// Convert `org/repo` into `models--org--repo` inside the hub cache.
fn repo_cache_dir(hub_dir: &Path, repo_id: &str) -> PathBuf {
    let folder = format!("models--{}", repo_id.replace('/', "--"));
    hub_dir.join(folder)
}

/// Return the resolved snapshot path if `repo_id` is already present in `hub_dir`.
pub fn cached_snapshot(hub_dir: &Path, repo_id: &str) -> Option<PathBuf> {
    let base = repo_cache_dir(hub_dir, repo_id);
    if let Ok(rev) = std::fs::read_to_string(base.join("refs").join("main")) {
        let snap = base.join("snapshots").join(rev.trim());
        if snap.is_dir() {
            return Some(snap);
        }
    }
    let snaps = std::fs::read_dir(base.join("snapshots")).ok()?;
    for entry in snaps.flatten() {
        if entry.path().is_dir() {
            return Some(entry.path());
        }
    }
    None
}

/// Pure-Rust Hugging Face Hub downloader. Writes into
/// `models--<org>--<repo>/snapshots/<sha>/` + `refs/main` so `hanzo-engine`
/// (`hf-hub`) loads the cached snapshot offline with zero Python CLIs.
async fn pull_native_hf(repo_id: &str, include: &[&str], hub_dir: &Path) -> Result<PathBuf> {
    if !repo_id.contains('/') {
        bail!(
            "model `{repo_id}` must be `<org>/<model>` (for example `zenlm/zen-nano-0.6b`) or a known alias (`zen-nano`)"
        );
    }
    let api_base =
        std::env::var("HF_ENDPOINT").unwrap_or_else(|_| "https://huggingface.co".to_string());
    let api_base = api_base.trim_end_matches('/');
    let token = std::env::var("HF_TOKEN")
        .ok()
        .or_else(|| std::env::var("HUGGING_FACE_HUB_TOKEN").ok())
        .filter(|s| !s.trim().is_empty());

    let client = reqwest::Client::builder()
        .user_agent(format!("hanzo-cli/{}", env!("CARGO_PKG_VERSION")))
        .build()?;

    let meta_url = format!("{api_base}/api/models/{repo_id}");
    let mut req = client.get(&meta_url);
    if let Some(ref t) = token {
        req = req.bearer_auth(t);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("fetching model metadata from {meta_url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("model `{repo_id}` lookup failed ({status}): {body}");
    }
    let meta: serde_json::Value = resp
        .json()
        .await
        .context("parsing Hugging Face model metadata")?;
    let sha = meta["sha"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("main")
        .to_string();
    let siblings = meta["siblings"]
        .as_array()
        .ok_or_else(|| anyhow!("model `{repo_id}` metadata contained no file list (`siblings`)"))?;

    let base = repo_cache_dir(hub_dir, repo_id);
    let refs_dir = base.join("refs");
    let snap_dir = base.join("snapshots").join(&sha);
    std::fs::create_dir_all(&refs_dir)?;
    std::fs::create_dir_all(&snap_dir)?;

    let files: Vec<&str> = siblings
        .iter()
        .filter_map(|s| s["rfilename"].as_str())
        .filter(|f| !f.starts_with(".git"))
        .filter(|f| included(include, f))
        .collect();

    if files.is_empty() {
        bail!("model `{repo_id}` lists no downloadable files");
    }

    for (idx, rfile) in files.iter().enumerate() {
        let dest = snap_dir.join(rfile);
        if dest.exists()
            && std::fs::metadata(&dest)
                .map(|m| m.len() > 0)
                .unwrap_or(false)
        {
            println!(
                "  {} [{}/{}] {} (cached)",
                "•".green(),
                idx + 1,
                files.len(),
                rfile
            );
            continue;
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let url = format!("{api_base}/{repo_id}/resolve/{sha}/{rfile}");
        print!(
            "  {} [{}/{}] {} ...",
            "↓".cyan(),
            idx + 1,
            files.len(),
            rfile
        );
        let _ = std::io::stdout().flush();

        let mut dl = client.get(&url);
        if let Some(ref t) = token {
            dl = dl.bearer_auth(t);
        }
        let mut res = dl
            .send()
            .await
            .with_context(|| format!("downloading {url}"))?;
        if !res.status().is_success() {
            println!();
            bail!(
                "failed to download `{rfile}` from {url}: HTTP {}",
                res.status()
            );
        }

        let part = dest.with_extension("part");
        let mut out =
            std::fs::File::create(&part).with_context(|| format!("creating {}", part.display()))?;
        let mut total: u64 = 0;
        while let Some(chunk) = res
            .chunk()
            .await
            .with_context(|| format!("reading {rfile}"))?
        {
            out.write_all(&chunk)?;
            total += chunk.len() as u64;
        }
        out.flush()?;
        std::fs::rename(&part, &dest)?;
        println!(" {:.2} MiB", total as f64 / (1024.0 * 1024.0));
    }

    std::fs::write(refs_dir.join("main"), &sha)?;
    Ok(snap_dir)
}

/// `hanzo pull MODEL` / `hanzo engine pull MODEL` / `hanzo sandbox pull MODEL` —
/// download model weights to the local Hugging Face Hub cache (or target node).
pub async fn pull(model: &str, node: &str) -> Result<()> {
    if let Some(plan) = local_plan(model, on_apple_silicon()) {
        for f in &plan.fetches {
            fetch(f.repo, &f.include, node).await?;
        }
        println!("  Run locally:  {}", format!("hanzo run {model}").cyan());
        return Ok(());
    }
    let resolved = resolve_model_id(model);
    if resolved != model {
        println!(
            "{} Resolved `{}` → `{}`",
            "→".cyan(),
            model,
            resolved.cyan().bold()
        );
    }
    fetch(resolved, &[], node).await?;
    println!(
        "  Serve locally on :1234:  {}",
        format!("hanzo model serve {resolved}").cyan()
    );
    Ok(())
}

async fn fetch(resolved: &str, include: &[&str], node: &str) -> Result<()> {
    let hub_dir = hf_hub_dir();
    println!(
        "{} Pulling `{}` to {} (target: {}, pure Rust)...",
        "→".cyan(),
        resolved.cyan().bold(),
        hub_dir.display(),
        node
    );

    let snap = pull_native_hf(resolved, include, &hub_dir).await?;

    println!(
        "{} Ready: `{}` ({})",
        "✓".green().bold(),
        resolved.bold(),
        snap.display()
    );
    Ok(())
}

#[allow(dead_code)]
fn dir_bytes(path: &Path) -> u64 {
    let mut sum = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                if meta.is_dir() {
                    sum += dir_bytes(&p);
                } else if meta.is_file() {
                    sum += meta.len();
                }
            }
        }
    }
    sum
}

/// `hanzo engine list` — list locally cached models in the Hugging Face Hub cache.
#[allow(dead_code)]
pub fn list() -> Result<()> {
    let hub_dir = hf_hub_dir();
    let mut rows: Vec<(String, u64, String)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&hub_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(rest) = name.strip_prefix("models--") {
                let repo_id = rest.replacen("--", "/", 1);
                let path = entry.path();
                let bytes = dir_bytes(&path.join("blobs")).max(dir_bytes(&path.join("snapshots")));
                let rev = std::fs::read_to_string(path.join("refs").join("main"))
                    .map(|s| s.trim().chars().take(8).collect::<String>())
                    .unwrap_or_else(|_| "-".to_string());
                rows.push((repo_id, bytes, rev));
            }
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    if rows.is_empty() {
        println!(
            "No local models cached in {}. Pull one with `hanzo pull zenlm/zen-nano-0.6b`.",
            hub_dir.display()
        );
        return Ok(());
    }

    println!("{:<44} {:>10}  REV", "MODEL", "SIZE");
    for (repo, bytes, rev) in rows {
        let size = if bytes >= 1024 * 1024 * 1024 {
            format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
        } else {
            format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
        };
        println!("{:<44} {:>10}  {}", repo, size, rev);
    }
    Ok(())
}

/// `hanzo engine serve MODEL [--overlay FILE] [-- engine args…]`
pub async fn serve(
    cfg: &Config,
    model: String,
    overlay: Option<String>,
    mut passthrough: Vec<String>,
) -> Result<()> {
    let bin = engine_bin().ok_or_else(|| {
        anyhow!(
            "engine not found. Set HANZO_ENGINE_BIN=/path/to/hanzo-engine (from \
             git@git.hanzo.zt:hanzoai/engine.git), or put `hanzo-engine` on PATH (we do not build the engine \
             here — CI/CD does)."
        )
    })?;
    if let Some(plan) = local_plan(&model, on_apple_silicon()) {
        for f in &plan.fetches {
            if cached_snapshot(&hf_hub_dir(), f.repo).is_none() {
                fetch(f.repo, &f.include, "local").await?;
            }
        }
        let snap = |repo: &str| {
            cached_snapshot(&hf_hub_dir(), repo).ok_or_else(|| {
                anyhow!("`{repo}` is not in the local cache; run `hanzo model pull {model}`")
            })
        };
        let (argv, resolved) = match &plan.gguf {
            Some(g) => (
                gguf_argv(
                    &snap(plan.fetches[0].repo)?,
                    &snap(plan.fetches[1].repo)?,
                    &g.files,
                    &passthrough,
                ),
                plan.fetches[0].repo.to_string(),
            ),
            None => {
                let repo = plan.fetches[0].repo.to_string();
                let mut a = vec!["serve".to_string(), "-m".to_string(), repo.clone()];
                a.extend(passthrough);
                (a, repo)
            }
        };
        println!(
            "{} serving {} on a local /v1 chat-completions endpoint",
            "→".cyan(),
            resolved.cyan().bold()
        );
        return launch::exec_linked(
            cfg,
            "engine",
            &format!("hanzo engine serve {resolved}"),
            &bin,
            &argv,
            Vec::new(),
        )
        .await;
    }
    let resolved = resolve_model_id(&model).to_string();
    println!(
        "{} serving {} on a local /v1 chat-completions endpoint",
        "→".cyan(),
        resolved.cyan().bold()
    );
    if let Some(ref ov) = overlay {
        println!("  {} applying .pleo overlay: {}", "•".green(), ov.bold());
        passthrough.push("--overlay".to_string());
        passthrough.push(ov.clone());
    }
    let title = format!("hanzo engine serve {resolved}");
    let mut argv = vec!["serve".to_string(), "-m".to_string(), resolved];
    argv.extend(passthrough);
    launch::exec_linked(cfg, "engine", &title, &bin, &argv, Vec::new()).await
}

/// `hanzo engine up` — bring up the native bare-metal GPU engine & router
pub async fn up() -> Result<()> {
    println!(
        "{}",
        "Bringing up native bare-metal GPU inference engine & router..."
            .cyan()
            .bold()
    );
    let res = reqwest::get("http://127.0.0.1:1235/health").await;
    if res.is_err() {
        println!("  {} Starting hanzo-router (:1235)...", "→".cyan());
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "restart", "hanzo-router.service"])
            .status();
    } else {
        println!("  {} hanzo-router is active (:1235)", "●".green());
    }
    Ok(())
}

/// `hanzo engine down` — stop the native bare-metal GPU engine & router
pub async fn down() -> Result<()> {
    println!(
        "{}",
        "Stopping native bare-metal GPU inference engine & router..."
            .cyan()
            .bold()
    );
    if !crate::commands::lifecycle::client::hermetic_test_mode() {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "stop", "hanzo-router.service"])
            .status();
    }
    println!("  {} hanzo-router stopped", "●".yellow());
    Ok(())
}
