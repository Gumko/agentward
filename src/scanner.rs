use crate::rules::{code, ide, infra, pii, prompt, secrets, unicode};
use crate::types::{AgentLocation, Finding, ScanConfig, ScanReport};
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};

/// Checks if a byte slice looks like a binary file (contains NUL bytes in the first 8KB).
fn is_binary(bytes: &[u8]) -> bool {
    let check_len = bytes.len().min(8192);
    bytes[..check_len].contains(&0)
}

/// Scans an in-memory text buffer with a virtual filename (used by MCP `scan_text` and tests).
pub fn scan_text(virtual_name: &str, content: &str, config: &ScanConfig) -> ScanReport {
    let path = Path::new(virtual_name);
    let findings = scan_content(virtual_name, path, content, config);
    ScanReport::from_findings(virtual_name.to_string(), 1, findings)
}

/// Runs all enabled rule engines against a single file's content.
fn scan_content(display_path: &str, path: &Path, content: &str, config: &ScanConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(secrets::scan_secrets(display_path, content, config.check_entropy));
    findings.extend(pii::scan_pii(display_path, content));
    findings.extend(unicode::scan_unicode(display_path, content));
    findings.extend(prompt::scan_prompts_and_mcp(display_path, path, content));
    findings.extend(code::scan_code(display_path, path, content));
    findings.extend(infra::scan_infra_and_models(display_path, content));
    findings.extend(ide::scan_ide_and_git(display_path, path, content));

    findings.retain(|f| f.severity >= config.min_severity);
    findings
}

/// Scans a single file on disk.
fn scan_single_file(path: &Path, config: &ScanConfig) -> Option<Vec<Finding>> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }

    // Check legacy unsafe binary ML model extensions (.pkl, .pt, .pth, .ckpt) without reading gigabytes
    if let Some(model_finding) = infra::scan_model_filename(path) {
        let mut out = Vec::new();
        if model_finding.severity >= config.min_severity {
            out.push(model_finding);
        }
        return Some(out);
    }

    if meta.len() > config.max_file_size_bytes {
        return None;
    }

    let bytes = fs::read(path).ok()?;
    if is_binary(&bytes) {
        return None;
    }

    let content = String::from_utf8_lossy(&bytes);
    let display_path = path.to_string_lossy().to_string();
    Some(scan_content(&display_path, path, &content, config))
}

/// Recursively scans a file or directory in parallel using `ignore` + `rayon`.
pub fn scan_path(target: &Path, config: &ScanConfig) -> Result<ScanReport, String> {
    if !target.exists() {
        return Err(format!("Target path does not exist: {}", target.display()));
    }

    if target.is_file() {
        let findings = scan_single_file(target, config).unwrap_or_default();
        return Ok(ScanReport::from_findings(
            target.to_string_lossy().to_string(),
            1,
            findings,
        ));
    }

    let mut files: Vec<PathBuf> = Vec::new();
    collect_files(target, config.include_hidden, &mut files);

    let results: Vec<Vec<Finding>> = files
        .par_iter()
        .filter_map(|file| scan_single_file(file, config))
        .collect();

    let files_scanned = results.len();
    let findings: Vec<Finding> = results.into_iter().flatten().collect();

    Ok(ScanReport::from_findings(
        target.to_string_lossy().to_string(),
        files_scanned,
        findings,
    ))
}

fn collect_files(dir: &Path, include_hidden: bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if name_str.as_ref() == ".git" {
            // Do not skip `.git/config` or `.git/hooks/*` — GitSpawn RCE lives there!
            let git_cfg = path.join("config");
            if git_cfg.is_file() {
                out.push(git_cfg);
            }
            let hooks_dir = path.join("hooks");
            if let Ok(hook_entries) = fs::read_dir(hooks_dir) {
                for hook in hook_entries.flatten() {
                    let hp = hook.path();
                    let hname = hook.file_name().to_string_lossy().to_lowercase();
                    if hp.is_file() && !hname.ends_with(".sample") {
                        out.push(hp);
                    }
                }
            }
            continue;
        }
        if matches!(
            name_str.as_ref(),
            "node_modules" | "target" | ".venv" | "venv" | "__pycache__" | "dist" | "build"
        ) {
            continue;
        }
        if !include_hidden && name_str.starts_with('.') {
            continue;
        }

        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_files(&path, include_hidden, out);
        } else if ft.is_file() {
            out.push(path);
        }
    }
}

/// Discovers common local AI coding-agent configuration and skill directories.
pub fn discover_agent_locations() -> Vec<AgentLocation> {
    let mut locations = Vec::new();

    if let Some(home) = dirs::home_dir() {
        // 1. Claude (Code + Desktop MCP combined into one tile; skip ~/.claude/projects chat logs)
        let claude_code = home.join(".claude");
        let mut claude_scan = vec![
            claude_code.join("settings.json"),
            claude_code.join("settings.local.json"),
            claude_code.join("CLAUDE.md"),
            claude_code.join("skills"),
            claude_code.join("commands"),
            claude_code.join("hooks"),
            claude_code.join("agents"),
            claude_code.join("plugins"),
        ];
        if let Some(config_dir) = dirs::config_dir() {
            claude_scan.push(config_dir.join("Claude").join("claude_desktop_config.json"));
        }
        let claude_exists = claude_code.exists() || claude_scan.iter().any(|p| p.exists());
        locations.push(AgentLocation {
            agent: "Claude (Code & Desktop MCP)".to_string(),
            path: claude_code,
            scan_paths: claude_scan,
            exists: claude_exists,
        });

        // 2. Gemini / Antigravity (combines ~/.gemini/antigravity + ~/.gemini/config)
        let agy_root = home.join(".gemini").join("antigravity");
        let gemini_cfg = home.join(".gemini").join("config");
        let agy_skills = agy_root.join("skills");
        let agy_mcp = agy_root.join("mcp_config.json");
        let agy_exists = agy_root.exists() || gemini_cfg.exists();
        locations.push(AgentLocation {
            agent: "Gemini / Antigravity".to_string(),
            path: agy_root,
            scan_paths: vec![agy_skills, agy_mcp, gemini_cfg],
            exists: agy_exists,
        });

        // 3. Cursor / Grok Build
        let cursor_dir = home.join(".cursor");
        let grok_dir = home.join(".grok");
        let cursor_exists = cursor_dir.exists() || grok_dir.exists();
        locations.push(AgentLocation {
            agent: "Cursor / Grok Build".to_string(),
            path: if !cursor_dir.exists() && grok_dir.exists() {
                grok_dir.clone()
            } else {
                cursor_dir.clone()
            },
            scan_paths: vec![cursor_dir, grok_dir],
            exists: cursor_exists,
        });

        // 4. OpenAI Codex
        let codex_dir = home.join(".codex");
        let codex_exists = codex_dir.exists();
        locations.push(AgentLocation {
            agent: "OpenAI Codex".to_string(),
            path: codex_dir.clone(),
            scan_paths: vec![codex_dir],
            exists: codex_exists,
        });
    }

    locations
}

/// Scans all existing local AI agent skill/config directories and combines the findings.
pub fn audit_local_agents(config: &ScanConfig) -> ScanReport {
    let locations = discover_agent_locations();
    let existing: Vec<AgentLocation> = locations.into_iter().filter(|l| l.exists).collect();

    let mut total_files = 0usize;
    let mut all_findings = Vec::new();

    for loc in &existing {
        for p in &loc.scan_paths {
            if p.exists() {
                if let Ok(report) = scan_path(p, config) {
                    total_files += report.summary.files_scanned;
                    all_findings.extend(report.findings);
                }
            }
        }
    }

    let target_label = if existing.is_empty() {
        "local-agents (none found)".to_string()
    } else {
        existing
            .iter()
            .map(|l| format!("{}: {}", l.agent, l.path.display()))
            .collect::<Vec<_>>()
            .join("; ")
    };

    ScanReport::from_findings(target_label, total_files, all_findings)
}
