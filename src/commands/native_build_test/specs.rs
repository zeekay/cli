//! Pure-Rust HIPs / ZIPs specification corpus validator (zero Python).

use anyhow::{anyhow, Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{NativeRunReceipt, TargetKind};

/// Valid HIP/ZIP status vocabulary.
const VALID_SPEC_STATUSES: &[&str] = &[
    "Draft",
    "Review",
    "Last Call",
    "Final",
    "Living",
    "Stagnant",
    "Withdrawn",
    "Superseded",
    "Deprecated",
];

// ── Pure-Rust HIPs / ZIPs Spec Corpus Validator (Zero Python) ────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SpecKind {
    Hip,
    Zip,
}

impl SpecKind {
    fn key(self) -> &'static str {
        match self {
            Self::Hip => "hip",
            Self::Zip => "zip",
        }
    }
    fn prefix(self) -> &'static str {
        match self {
            Self::Hip => "hip-",
            Self::Zip => "zip-",
        }
    }
    fn dir_name(self) -> &'static str {
        match self {
            Self::Hip => "HIPs",
            Self::Zip => "ZIPs",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SpecValidationReport {
    pub corpus: String,
    pub validated: usize,
    pub errors: Vec<String>,
    pub duration_ms: u64,
}

fn dir_has_spec_files(dir: &Path, kind: SpecKind) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        name.starts_with(kind.prefix()) && name.ends_with(".md")
    })
}

pub(super) fn find_spec_corpus(root: &Path) -> Option<(PathBuf, SpecKind)> {
    for kind in [SpecKind::Hip, SpecKind::Zip] {
        let sub = root.join(kind.dir_name());
        if sub.is_dir() && dir_has_spec_files(&sub, kind) {
            return Some((sub, kind));
        }
    }
    for kind in [SpecKind::Hip, SpecKind::Zip] {
        if dir_has_spec_files(root, kind) {
            return Some((root.to_path_buf(), kind));
        }
    }
    None
}

fn parse_filename_spec_id(filename: &str, kind: SpecKind) -> Option<u64> {
    let lower = filename.to_ascii_lowercase();
    let rest = lower.strip_prefix(kind.prefix())?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn extract_frontmatter(text: &str) -> Option<&str> {
    let s = text.strip_prefix('\u{feff}').unwrap_or(text);
    let after_open = s
        .strip_prefix("---\n")
        .or_else(|| s.strip_prefix("---\r\n"))?;
    for (idx, _) in after_open.match_indices("---") {
        let at_line_start = idx == 0 || after_open.as_bytes()[idx - 1] == b'\n';
        let after_end = &after_open[idx + 3..];
        let at_line_end = after_end.is_empty()
            || after_end.starts_with('\n')
            || after_end.starts_with("\r\n");
        if at_line_start && at_line_end {
            return Some(&after_open[..idx]);
        }
    }
    None
}

fn parse_frontmatter_fields(fm: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut fields = BTreeMap::new();
    let mut requires_tokens = Vec::new();
    let mut in_requires_list = false;

    for raw_line in fm.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if in_requires_list && (line.starts_with(' ') || line.starts_with('\t')) {
            if let Some(item) = trimmed.strip_prefix('-') {
                push_requires_tokens(item.trim(), &mut requires_tokens);
                continue;
            }
        }
        in_requires_list = false;
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "requires" {
                if val.is_empty() {
                    in_requires_list = true;
                } else {
                    push_requires_tokens(val, &mut requires_tokens);
                }
            }
            let unquoted = val.trim_matches(|c| c == '"' || c == '\'').trim();
            fields.insert(key, unquoted.to_string());
        }
    }
    (fields, requires_tokens)
}

fn push_requires_tokens(raw: &str, out: &mut Vec<String>) {
    let stripped = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if stripped.is_empty() || stripped.eq_ignore_ascii_case("none") {
        return;
    }
    for tok in stripped.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let clean = tok.trim().trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']');
        if !clean.is_empty() {
            out.push(clean.to_string());
        }
    }
}

/// Pure-Rust validator for `HIPs/` or `ZIPs/` markdown specification corpora.
pub fn validate_spec_corpus(root: &Path) -> Result<SpecValidationReport> {
    let started = Instant::now();
    let (dir, kind) = find_spec_corpus(root).ok_or_else(|| {
        anyhow!(
            "no HIPs/ or ZIPs/ spec corpus found in {}",
            root.display()
        )
    })?;

    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| {
                        let lower = n.to_ascii_lowercase();
                        lower.starts_with(kind.prefix()) && lower.ends_with(".md")
                    })
        })
        .collect();
    files.sort();

    let mut seen_ids: BTreeMap<u64, String> = BTreeMap::new();
    let mut pending_requires: Vec<(String, Vec<String>)> = Vec::new();
    let mut errors = Vec::new();

    for path in &files {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<unknown>")
            .to_string();
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{fname}: failed to read: {e}"));
                continue;
            }
        };
        let Some(fm) = extract_frontmatter(&text) else {
            errors.push(format!("{fname}: missing or unclosed YAML frontmatter"));
            continue;
        };
        let (fields, req_tokens) = parse_frontmatter_fields(fm);

        // 1. Numeric ID matching filename
        let file_id = parse_filename_spec_id(&fname, kind);
        match fields.get(kind.key()) {
            None => errors.push(format!("{fname}: missing `{}:` frontmatter ID", kind.key())),
            Some(raw_id) => match raw_id.parse::<u64>() {
                Err(_) => errors.push(format!(
                    "{fname}: non-numeric `{}` ID `{raw_id}`",
                    kind.key()
                )),
                Ok(id) => {
                    if let Some(expected) = file_id {
                        if id != expected {
                            errors.push(format!(
                                "{fname}: frontmatter `{}: {id}` does not match filename ID {expected}",
                                kind.key()
                            ));
                        }
                    }
                    if let Some(prev) = seen_ids.insert(id, fname.clone()) {
                        errors.push(format!(
                            "{fname}: duplicate `{}` ID {id} (already defined in {prev})",
                            kind.key()
                        ));
                    }
                }
            },
        }

        // 2. Valid status vocabulary
        match fields.get("status") {
            None => errors.push(format!("{fname}: missing `status:` frontmatter field")),
            Some(status) => {
                if !VALID_SPEC_STATUSES
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(status))
                {
                    errors.push(format!(
                        "{fname}: invalid status `{status}` (expected one of: {})",
                        VALID_SPEC_STATUSES.join("|")
                    ));
                }
            }
        }

        if !req_tokens.is_empty() {
            pending_requires.push((fname, req_tokens));
        }
    }

    // 3. Validate `requires:` references against full corpus ID set
    let same_prefix = format!("{}-", kind.key().to_ascii_uppercase());
    for (fname, tokens) in pending_requires {
        for tok in tokens {
            let upper = tok.to_ascii_uppercase();
            if tok.chars().all(|c| c.is_ascii_digit()) {
                match tok.parse::<u64>() {
                    Ok(id) if seen_ids.contains_key(&id) => {}
                    Ok(id) => errors.push(format!(
                        "{fname}: broken `requires:` reference `{id}` (not found in {})",
                        kind.dir_name()
                    )),
                    Err(_) => errors.push(format!("{fname}: invalid `requires:` token `{tok}`")),
                }
            } else if let Some(rest) = upper.strip_prefix(&same_prefix) {
                match rest.parse::<u64>() {
                    Ok(id) if seen_ids.contains_key(&id) => {}
                    Ok(id) => errors.push(format!(
                        "{fname}: broken `requires:` reference `{tok}` (ID {id} not found in {})",
                        kind.dir_name()
                    )),
                    Err(_) => errors.push(format!("{fname}: invalid `requires:` token `{tok}`")),
                }
            } else if upper.contains('-')
                && upper
                    .split_once('-')
                    .is_some_and(|(pfx, num)| {
                        !pfx.is_empty()
                            && pfx.chars().all(|c| c.is_ascii_alphabetic())
                            && !num.is_empty()
                            && num.chars().all(|c| c.is_ascii_digit())
                    })
            {
                // External cross-corpus reference (e.g., LP-100, EIP-712, ZIP-0010 in HIPs).
            } else {
                errors.push(format!("{fname}: invalid `requires:` token `{tok}`"));
            }
        }
    }

    Ok(SpecValidationReport {
        corpus: kind.dir_name().to_string(),
        validated: files.len(),
        errors,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

pub(super) fn receipt_from_spec_report(
    kind: &str,
    report: SpecValidationReport,
    git_sha: Option<String>,
) -> NativeRunReceipt {
    let ok = report.errors.is_empty();
    let mut summary = format!(
        "{} specs validated, {} errors in {} ms ({})",
        report.validated,
        report.errors.len(),
        report.duration_ms,
        report.corpus
    );
    if !ok {
        let sample: Vec<&str> = report.errors.iter().take(5).map(String::as_str).collect();
        summary.push_str(": ");
        summary.push_str(&sample.join("; "));
    }
    NativeRunReceipt {
        kind: kind.to_string(),
        toolchain: "hanzo-spec-validator".to_string(),
        target: TargetKind::SpecCorpus.as_str().to_string(),
        ok,
        duration_ms: report.duration_ms,
        peak_rss_kib: None,
        git_sha,
        exit_code: if ok { 0 } else { 1 },
        artifact_sha256: None,
        summary: Some(summary),
        results: Vec::new(),
    }
}

